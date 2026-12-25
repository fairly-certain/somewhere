import { afterAll, describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  AsyncSemaphore,
  buildStagedFileVerifyCommand,
  buildStagedScriptRunCommand,
  buildStagedStdinRunCommand,
  detachedLaunchCommandBytes,
  EventualConsistencyCache,
  ExecConcurrencyGuard,
  OutcomeUnknown,
  parseStagedFileVerification,
  rateLimitedRefusal,
  Reason,
  Refusal,
  runDetachedWithDrain,
  sha256Hex,
  stagedPartName,
  stagedStdinPaths,
  stageStdinVerified,
  State,
  SW_PROVIDER_RATE_LIMITED,
  verifyStagedFile,
  waitForExecReady,
  type GuestExec,
  type GuestExecOptions,
  type GuestExecResult,
  type RunOutputWriter,
} from "../src/index.ts";

const tick = (ms = 0) => new Promise<void>((resolve) => setTimeout(resolve, ms));

async function caught(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new Error("expected the promise to reject");
}

interface ExecCall extends GuestExecOptions {
  command: string;
}

/** A GuestExec that really runs the command in a local `/bin/sh`, like a guest would. */
function shExec(calls?: ExecCall[], env?: Record<string, string>): GuestExec {
  return async (command, options) => {
    calls?.push({ command, ...options });
    const proc = Bun.spawn(["/bin/sh", "-c", command], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
      ...(env ? { env } : {}),
    });
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    return { kind: "ran", exitCode, stdout, stderr };
  };
}

const scratch = mkdtempSync(join(tmpdir(), "sw-exec-hardening-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

/**
 * The shells a guest's `sh` may be, each as a directory holding it under the name `sh`. dash
 * is `/bin/sh` on Debian and Ubuntu, bash on Fedora and RHEL, busybox ash on Alpine. They
 * differ where it matters here: bash reads `((` as arithmetic, dash does not.
 */
const guestShells: Array<{ name: string; binDir: string }> = ["dash", "bash", "busybox"].flatMap((name) => {
  const found = Bun.which(name);
  if (!found) return [];
  const binDir = join(scratch, `sh-${name}`);
  mkdirSync(binDir, { recursive: true });
  symlinkSync(found, join(binDir, "sh"));
  return [{ name, binDir }];
});

/** A GuestExec whose `sh`, for the command and for every `sh` it starts in turn, is the one in `binDir`. */
function shellExec(binDir: string, calls?: ExecCall[]): GuestExec {
  return async (command, options) => {
    calls?.push({ command, ...options });
    const proc = Bun.spawn([join(binDir, "sh"), "-c", command], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
      env: { ...process.env, PATH: `${binDir}:${process.env.PATH ?? ""}` },
    });
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    return { kind: "ran", exitCode, stdout, stderr };
  };
}
let scratchSeq = 0;
function scratchDir(): string {
  const dir = join(scratch, `d${scratchSeq++}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

function collector(): { writer: RunOutputWriter; out: () => string; err: () => string } {
  const outs: Buffer[] = [];
  const errs: Buffer[] = [];
  return {
    writer: {
      stdout: async (chunk) => void outs.push(Buffer.from(chunk)),
      stderr: async (chunk) => void errs.push(Buffer.from(chunk)),
      truncated: () => {},
    },
    out: () => Buffer.concat(outs).toString("utf8"),
    err: () => Buffer.concat(errs).toString("utf8"),
  };
}

describe("AsyncSemaphore", () => {
  test("rejects a limit that is not a positive integer", () => {
    for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => new AsyncSemaphore(bad)).toThrow(RangeError);
    }
  });

  test("bounds concurrency and hands permits to waiters in FIFO order", async () => {
    const sem = new AsyncSemaphore(2);
    const order: number[] = [];
    let active = 0;
    let peak = 0;
    const gates: Array<() => void> = [];
    const jobs = Array.from({ length: 6 }, (_, i) =>
      sem.run(async () => {
        order.push(i);
        active++;
        peak = Math.max(peak, active);
        await new Promise<void>((resolve) => gates.push(resolve));
        active--;
      }),
    );
    await tick();
    expect(sem.active).toBe(2);
    expect(sem.queued).toBe(4);
    while (gates.length > 0) {
      gates.shift()!();
      await tick();
    }
    await Promise.all(jobs);
    expect(order).toEqual([0, 1, 2, 3, 4, 5]);
    expect(peak).toBe(2);
    expect(sem.isIdle()).toBe(true);
  });

  test("a late arrival cannot overtake a queued waiter during handoff", async () => {
    const sem = new AsyncSemaphore(1);
    const release = await sem.acquire();
    const order: string[] = [];
    const queued = sem.acquire().then((r) => {
      order.push("queued");
      return r;
    });
    release();
    // The permit was handed over, not freed: a new acquire must queue behind it.
    expect(sem.active).toBe(1);
    const late = sem.acquire().then((r) => {
      order.push("late");
      return r;
    });
    (await queued)();
    (await late)();
    expect(order).toEqual(["queued", "late"]);
    expect(sem.isIdle()).toBe(true);
  });

  test("a wait timeout rejects with onTimeout, frees the queue slot and keeps the permit count right", async () => {
    const sem = new AsyncSemaphore(1);
    const release = await sem.acquire();
    const err = await caught(sem.acquire({ timeoutMs: 15, onTimeout: () => new Error("saturated") }));
    expect((err as Error).message).toBe("saturated");
    expect(sem.queued).toBe(0);
    expect(sem.active).toBe(1);
    release();
    expect(sem.isIdle()).toBe(true);
    (await sem.acquire({ timeoutMs: 0 }))();
  });

  test("a default timeout error names the wait, and timeoutMs 0 fails at once when saturated", async () => {
    const sem = new AsyncSemaphore(1);
    const release = await sem.acquire();
    expect(((await caught(sem.acquire({ timeoutMs: 10 }))) as Error).message).toContain("timed out after 10ms");
    const started = Date.now();
    expect(((await caught(sem.acquire({ timeoutMs: 0 }))) as Error).message).toContain("timed out");
    expect(Date.now() - started).toBeLessThan(50);
    release();
  });

  test("an abort rejects a queued or pre-aborted acquire with the signal reason", async () => {
    const sem = new AsyncSemaphore(1);
    const release = await sem.acquire();
    const ac = new AbortController();
    const waiting = caught(sem.acquire({ signal: ac.signal, timeoutMs: 5_000 }));
    await tick();
    expect(sem.queued).toBe(1);
    ac.abort(new Error("cancelled-wait"));
    expect(((await waiting) as Error).message).toBe("cancelled-wait");
    expect(sem.queued).toBe(0);
    expect(((await caught(sem.acquire({ signal: ac.signal }))) as Error).message).toBe("cancelled-wait");
    const plain = new AbortController();
    plain.abort("not-an-error");
    expect(((await caught(sem.acquire({ signal: plain.signal }))) as Error).message).toBe("aborted");
    release();
    expect(sem.isIdle()).toBe(true);
  });

  test("an abort after the permit was handed over does not disturb the holder", async () => {
    const sem = new AsyncSemaphore(1);
    const release = await sem.acquire();
    const ac = new AbortController();
    const second = sem.acquire({ signal: ac.signal, timeoutMs: 5_000 });
    release();
    const releaseSecond = await second;
    ac.abort(new Error("too late"));
    await tick(10);
    expect(sem.active).toBe(1);
    releaseSecond();
    expect(sem.isIdle()).toBe(true);
  });

  test("the releaser is one-shot, so a double release cannot widen the limit", async () => {
    const sem = new AsyncSemaphore(1);
    const release = await sem.acquire();
    release();
    release();
    const a = await sem.acquire();
    expect(sem.active).toBe(1);
    const err = await caught(sem.acquire({ timeoutMs: 0 }));
    expect(err).toBeInstanceOf(Error);
    a();
  });

  test("run releases the permit when the callback throws", async () => {
    const sem = new AsyncSemaphore(1);
    const err = await caught(
      sem.run(async () => {
        throw new Error("boom");
      }),
    );
    expect((err as Error).message).toBe("boom");
    expect(sem.isIdle()).toBe(true);
  });
});

describe("ExecConcurrencyGuard", () => {
  test("validates its bounds", () => {
    expect(() => new ExecConcurrencyGuard({ provider: "p", maxGlobal: 0 })).toThrow(RangeError);
    expect(() => new ExecConcurrencyGuard({ provider: "p", maxPerSandbox: 1.5 })).toThrow(RangeError);
    expect(() => new ExecConcurrencyGuard({ provider: "p", waitMs: -1 })).toThrow(RangeError);
    const guard = new ExecConcurrencyGuard({ provider: "p" });
    expect([guard.maxGlobal, guard.maxPerSandbox, guard.waitMs]).toEqual([12, 3, 30_000]);
  });

  test("caps in-flight execs per sandbox and across the instance", async () => {
    const guard = new ExecConcurrencyGuard({ provider: "p", instanceId: "i", maxGlobal: 3, maxPerSandbox: 2, waitMs: 5_000 });
    let global = 0;
    let globalPeak = 0;
    const perBox = new Map<string, number>();
    const perBoxPeak = new Map<string, number>();
    const job = (box: string) =>
      guard.run(box, async () => {
        global++;
        globalPeak = Math.max(globalPeak, global);
        perBox.set(box, (perBox.get(box) ?? 0) + 1);
        perBoxPeak.set(box, Math.max(perBoxPeak.get(box) ?? 0, perBox.get(box)!));
        expect(guard.sandboxActive(box)).toBeLessThanOrEqual(2);
        await tick(5);
        perBox.set(box, perBox.get(box)! - 1);
        global--;
      });
    await Promise.all([...Array.from({ length: 6 }, () => job("a")), job("b"), job("b"), job("c"), job("c")]);
    expect(globalPeak).toBe(3);
    expect(Math.max(...perBoxPeak.values())).toBe(2);
    expect(guard.globalActive).toBe(0);
    expect(guard.globalQueued).toBe(0);
    expect(guard.trackedSandboxes).toBe(0);
  });

  test("per-sandbox saturation refuses with SW_PROVIDER_RATE_LIMITED instead of hanging", async () => {
    const guard = new ExecConcurrencyGuard({ provider: "boat.dev", instanceId: "i", maxGlobal: 4, maxPerSandbox: 1, waitMs: 30 });
    const release = await guard.acquire("bx_1");
    const started = Date.now();
    const err = await caught(guard.acquire("bx_1", { resource: "m-sat" }));
    expect(Date.now() - started).toBeGreaterThanOrEqual(25);
    expect(err).toBeInstanceOf(Refusal);
    const refusal = err as Refusal;
    expect(refusal.reason).toBe(SW_PROVIDER_RATE_LIMITED);
    expect(refusal.action).toBe("exec");
    expect(refusal.resource).toBe("m-sat");
    expect(refusal.message).toContain("boat.dev exec concurrency limit reached for m-sat (1 in-flight per sandbox) after waiting 30ms");
    // Another sandbox is unaffected, and the saturated one recovers after release.
    (await guard.acquire("bx_2"))();
    release();
    (await guard.acquire("bx_1"))();
    expect(guard.trackedSandboxes).toBe(0);
  });

  test("global saturation names the instance, returns the per-sandbox permit and prunes it", async () => {
    const guard = new ExecConcurrencyGuard({ provider: "e2b", instanceId: "inst-7", maxGlobal: 1, maxPerSandbox: 2, waitMs: 20 });
    const release = await guard.acquire("a");
    const err = await caught(guard.acquire("b", { action: "restore" }));
    const refusal = err as Refusal;
    expect(refusal.reason).toBe(SW_PROVIDER_RATE_LIMITED);
    expect(refusal.action).toBe("restore");
    expect(refusal.resource).toBe("b");
    expect(refusal.message).toContain("e2b global exec concurrency limit reached (1 in-flight across instance inst-7)");
    expect(guard.sandboxActive("b")).toBe(0);
    expect(guard.trackedSandboxes).toBe(1);
    release();
    expect(guard.trackedSandboxes).toBe(0);
  });

  test("both permits share one deadline", async () => {
    const waitMs = 400;
    const guard = new ExecConcurrencyGuard({ provider: "p", instanceId: "i", maxGlobal: 2, maxPerSandbox: 1, waitMs });
    const holdBox = await guard.acquire("box");
    const holdOther1 = await guard.acquire("other1");
    const started = Date.now();
    // Queues on the per-sandbox permit; the global bound is full as well.
    const pending = caught(guard.acquire("box"));
    // Queues on the global permit, ahead of `pending` in its FIFO.
    const other2 = guard.acquire("other2");
    // Halfway through the budget the sandbox permit frees. The global permit that comes back
    // with it is handed straight to `other2`, so `pending` now has to wait for a global one.
    await tick(waitMs / 2);
    holdBox();
    const holdOther2 = await other2;
    const err = await pending;
    const elapsed = Date.now() - started;
    expect((err as Refusal).reason).toBe(SW_PROVIDER_RATE_LIMITED);
    expect((err as Error).message).toContain("global exec concurrency limit reached");
    // One shared deadline refuses at ~waitMs. A fresh full wait for the global permit would
    // refuse at ~1.5 x waitMs; the bound sits between the two with slack on both sides.
    expect(elapsed).toBeGreaterThanOrEqual(waitMs - 20);
    expect(elapsed).toBeLessThan(waitMs * 1.3);
    holdOther1();
    holdOther2();
    expect(guard.globalActive).toBe(0);
    expect(guard.trackedSandboxes).toBe(0);
  });

  test("maxParallelPerSandbox is the smaller of the two bounds", () => {
    expect(new ExecConcurrencyGuard({ provider: "p", maxGlobal: 2, maxPerSandbox: 8 }).maxParallelPerSandbox).toBe(2);
    expect(new ExecConcurrencyGuard({ provider: "p", maxGlobal: 12, maxPerSandbox: 3 }).maxParallelPerSandbox).toBe(3);
  });

  test("an abort while queued rejects with the signal reason and leaks nothing", async () => {
    const guard = new ExecConcurrencyGuard({ provider: "p", maxGlobal: 4, maxPerSandbox: 1, waitMs: 5_000 });
    const release = await guard.acquire("a");
    const ac = new AbortController();
    const waiting = caught(guard.acquire("a", { signal: ac.signal }));
    await tick();
    ac.abort(new Error("op-cancelled"));
    expect(((await waiting) as Error).message).toBe("op-cancelled");
    release();
    expect(guard.trackedSandboxes).toBe(0);
    expect(guard.globalActive).toBe(0);
  });

  test("run releases both permits when the exec throws, and the releaser is one-shot", async () => {
    const guard = new ExecConcurrencyGuard({ provider: "p", maxGlobal: 1, maxPerSandbox: 1, waitMs: 10 });
    const err = await caught(
      guard.run("a", async () => {
        throw new OutcomeUnknown("exec", "transport died");
      }),
    );
    expect(err).toBeInstanceOf(OutcomeUnknown);
    expect(guard.globalActive).toBe(0);
    const release = await guard.acquire("a");
    release();
    release();
    const again = await guard.acquire("a");
    expect(guard.globalActive).toBe(1);
    again();
  });

  test("rateLimitedRefusal carries the reason, action and resource", () => {
    const refusal = rateLimitedRefusal("slow down", { resource: "m1" });
    expect([refusal.reason, refusal.action, refusal.resource, refusal.message]).toEqual([
      "SW_PROVIDER_RATE_LIMITED",
      "exec",
      "m1",
      "slow down",
    ]);
    expect(rateLimitedRefusal("x").resource).toBeUndefined();
  });
});

describe("waitForExecReady", () => {
  const ran = (exitCode: number, stderr = ""): GuestExecResult => ({ kind: "ran", exitCode, stdout: "", stderr });

  test("resolves on the first successful /bin/true probe", async () => {
    const calls: ExecCall[] = [];
    const report = await waitForExecReady({
      resource: "m1",
      exec: async (command, options) => {
        calls.push({ command, ...options });
        return ran(0);
      },
    });
    expect(report.attempts).toBe(1);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.command).toBe("/bin/true");
    expect(calls[0]!.tag).toBe("exec-ready-0");
    expect(calls[0]!.timeoutSeconds).toBe(5);
    expect(calls[0]!.httpTimeoutMs).toBe(7_000);
  });

  test("retries not-running, failing and throwing probes until one succeeds", async () => {
    const tags: string[] = [];
    const script: Array<() => GuestExecResult> = [
      () => ({ kind: "not_running", state: State.moving("starting") }),
      () => ran(127, "sh: not found"),
      () => {
        throw new OutcomeUnknown("exec", "connection reset");
      },
      () => {
        throw rateLimitedRefusal("busy");
      },
      () => ran(0),
    ];
    const report = await waitForExecReady({
      resource: "m1",
      pollMs: 1,
      exec: async (_command, options) => {
        tags.push(options.tag);
        return script[tags.length - 1]!();
      },
    });
    expect(report.attempts).toBe(5);
    expect(tags).toEqual(["exec-ready-0", "exec-ready-1", "exec-ready-2", "exec-ready-3", "exec-ready-4"]);
  });

  test("throws OutcomeUnknown naming the last failure when the budget runs out", async () => {
    let probes = 0;
    const err = await caught(
      waitForExecReady({
        resource: "m-slow",
        action: "create",
        timeoutMs: 40,
        pollMs: 5,
        exec: async () => {
          probes++;
          return ran(1, "agent not listening");
        },
      }),
    );
    expect(err).toBeInstanceOf(OutcomeUnknown);
    const message = (err as Error).message;
    expect(message).toContain("guest exec channel on m-slow did not become ready within 1s");
    expect(message).toContain(`after ${probes} probe(s)`);
    expect(message).toContain("/bin/true exited 1: agent not listening");
    expect(probes).toBeGreaterThan(1);
  });

  test("reports a not-running sandbox as the last failure", async () => {
    const err = await caught(
      waitForExecReady({
        resource: "m1",
        timeoutMs: 10,
        pollMs: 2,
        exec: async () => ({ kind: "not_running", state: State.stopped() }),
      }),
    );
    expect((err as Error).message).toContain("sandbox exec not ready yet (state=stopped)");
  });

  test("a refusal that a retry cannot cure ends the wait at once", async () => {
    for (const reason of [
      Reason.SW_PROVIDER_TARGET_ABSENT,
      Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
      Reason.SW_PROVIDER_KEY_CONFLICT,
    ]) {
      let probes = 0;
      const err = await caught(
        waitForExecReady({
          resource: "m1",
          pollMs: 1,
          exec: async () => {
            probes++;
            throw new Refusal(reason, "nope");
          },
        }),
      );
      expect((err as Refusal).reason).toBe(reason);
      expect(probes).toBe(1);
    }
  });

  test("isFatal overrides which errors end the wait", async () => {
    let probes = 0;
    const err = await caught(
      waitForExecReady({
        resource: "m1",
        pollMs: 1,
        isFatal: (e) => e instanceof Error && e.message === "fatal",
        exec: async () => {
          probes++;
          if (probes === 1) throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, "retry me");
          throw new Error("fatal");
        },
      }),
    );
    expect((err as Error).message).toBe("fatal");
    expect(probes).toBe(2);
  });

  test("an abort surfaces as OutcomeUnknown, before or during the wait", async () => {
    const pre = new AbortController();
    pre.abort();
    let probes = 0;
    const errPre = await caught(
      waitForExecReady({ resource: "m1", signal: pre.signal, action: "restore", exec: async () => (probes++, ran(0)) }),
    );
    expect(errPre).toBeInstanceOf(OutcomeUnknown);
    expect((errPre as Error).message).toContain("guest exec readiness probe aborted on m1");
    expect(probes).toBe(0);

    const ac = new AbortController();
    const errMid = await caught(
      waitForExecReady({
        resource: "m2",
        signal: ac.signal,
        pollMs: 5_000,
        exec: async () => {
          setTimeout(() => ac.abort(), 5);
          return ran(1);
        },
      }),
    );
    expect(errMid).toBeInstanceOf(OutcomeUnknown);
    expect((errMid as Error).message).toContain("aborted on m2");

    const acThrow = new AbortController();
    const errThrow = await caught(
      waitForExecReady({
        resource: "m3",
        signal: acThrow.signal,
        exec: async () => {
          acThrow.abort();
          throw new Error("socket closed");
        },
      }),
    );
    expect((errThrow as Error).message).toContain("aborted on m3");
  });

  test("backs off between probes up to maxPollMs", async () => {
    const at: number[] = [];
    await waitForExecReady({
      resource: "m1",
      pollMs: 10,
      backoffFactor: 8,
      maxPollMs: 40,
      timeoutMs: 20_000,
      exec: async () => {
        at.push(Date.now());
        return ran(at.length >= 5 ? 0 : 1);
      },
    });
    const gaps = at.slice(1).map((t, i) => t - at[i]!);
    // Clamped delays are 10, 40, 40, 40. Unclamped they would be 10, 80, 640, 5120, so the
    // upper bounds below have hundreds of milliseconds of slack for a loaded machine.
    expect(gaps[0]!).toBeGreaterThanOrEqual(8);
    expect(gaps[1]!).toBeGreaterThanOrEqual(38);
    expect(gaps[2]!).toBeGreaterThanOrEqual(38);
    expect(gaps[3]!).toBeGreaterThanOrEqual(38);
    expect(gaps[2]!).toBeLessThan(500);
    expect(gaps[3]!).toBeLessThan(2_000);
  });

  test("shrinks the probe timeouts to the remaining budget and honours a custom command", async () => {
    const calls: ExecCall[] = [];
    await waitForExecReady({
      resource: "m1",
      timeoutMs: 1_500,
      probeTimeoutSeconds: 5,
      command: "true",
      exec: async (command, options) => {
        calls.push({ command, ...options });
        return ran(0);
      },
    });
    expect(calls[0]!.command).toBe("true");
    expect(calls[0]!.timeoutSeconds).toBe(2);
    expect(calls[0]!.httpTimeoutMs).toBeLessThanOrEqual(1_500);
    expect(calls[0]!.httpTimeoutMs).toBeGreaterThanOrEqual(1_000);
  });
});

describe("verified stdin staging", () => {
  test("stagedStdinPaths salts by instance, key and nonce, and refuses a relative tmpDir", () => {
    const a = stagedStdinPaths("inst", "key", "n1");
    expect(a.remotePath).toMatch(/^\/tmp\/forge-stdin-[0-9a-f]{16}$/);
    expect(a.stagedDir).toBe(`${a.remotePath}.d`);
    expect(stagedStdinPaths("inst", "key", "n1")).toEqual(a);
    expect(stagedStdinPaths("inst", "key", "n2").remotePath).not.toBe(a.remotePath);
    expect(stagedStdinPaths("other", "key", "n1").remotePath).not.toBe(a.remotePath);
    expect(stagedStdinPaths("inst", "key").remotePath).not.toBe(stagedStdinPaths("inst", "key").remotePath);
    expect(stagedStdinPaths("inst", "key", "n1", "/var/tmp/").remotePath).toMatch(/^\/var\/tmp\/forge-stdin-/);
    expect(() => stagedStdinPaths("inst", "key", "n1", "tmp")).toThrow(RangeError);
  });

  test("the verify command builder refuses values it would have to splice unquoted", () => {
    const base = { remotePath: "/tmp/x", expectedBytes: 3, expectedSha256: sha256Hex(Buffer.from("abc")), label: "forge-test" };
    expect(() => buildStagedFileVerifyCommand({ ...base, expectedSha256: "ABC" })).toThrow(RangeError);
    expect(() => buildStagedFileVerifyCommand({ ...base, expectedSha256: `'; rm -rf / #`.padEnd(64, "0") })).toThrow(RangeError);
    expect(() => buildStagedFileVerifyCommand({ ...base, expectedBytes: -1 })).toThrow(RangeError);
    expect(() => buildStagedFileVerifyCommand({ ...base, expectedBytes: 1.5 })).toThrow(RangeError);
    expect(() => buildStagedFileVerifyCommand({ ...base, label: 'x"; id; "' })).toThrow(RangeError);
    expect(() => buildStagedStdinRunCommand({ remotePath: "/tmp/x", sha256: "nope", command: "cat", label: "l" })).toThrow(RangeError);
    expect(() =>
      buildStagedStdinRunCommand({ remotePath: "/tmp/x", sha256: base.expectedSha256, command: "cat", label: "l", mismatchText: "$(id)" }),
    ).toThrow(RangeError);
  });

  test("parseStagedFileVerification reads only well-formed lines", () => {
    expect(parseStagedFileVerification("noise\nBYTES=42\r\nSHA=ABCDEF\n")).toEqual({ bytes: 42, sha256: "abcdef" });
    expect(parseStagedFileVerification("BYTES=12x\n")).toEqual({ bytes: undefined, sha256: undefined });
    expect(parseStagedFileVerification("")).toEqual({ bytes: undefined, sha256: undefined });
  });

  test("stages, assembles and verifies binary stdin in a real shell, then feeds it to the command", async () => {
    const tmpDir = scratchDir();
    const stdin = randomBytes(150_001);
    const calls: ExecCall[] = [];
    const ac = new AbortController();
    const staged = await stageStdinVerified({
      exec: shExec(calls),
      stdin,
      instanceId: "inst",
      key: "k1",
      resource: "m1",
      label: "forge-test",
      chunkBytes: 16 * 1024,
      concurrency: 3,
      signal: ac.signal,
      tmpDir,
    });
    if (staged.kind !== "staged") throw new Error("expected staged");
    expect(staged.bytes).toBe(stdin.byteLength);
    expect(staged.digest).toBe(sha256Hex(stdin));
    expect(staged.remotePath.startsWith(`${tmpDir}/forge-stdin-`)).toBe(true);
    expect(readFileSync(staged.remotePath).equals(stdin)).toBe(true);
    expect(existsSync(`${staged.remotePath}.d`)).toBe(false);

    const tags = calls.map((c) => c.tag);
    expect(tags[0]).toBe("stdin-prep");
    expect(tags[tags.length - 1]).toBe("stdin-cat");
    expect(tags.slice(1, -1).sort()).toEqual(Array.from({ length: 10 }, (_, i) => `stdin-${i}`).sort());
    expect(calls.every((c) => c.signal === ac.signal)).toBe(true);

    const run = await shExec()(
      buildStagedStdinRunCommand({ remotePath: staged.remotePath, sha256: staged.digest, command: "wc -c; sh -c 'exit 7'", label: "forge-test" }),
      { tag: "run", timeoutSeconds: 30 },
    );
    if (run.kind !== "ran") throw new Error("expected ran");
    expect(run.exitCode).toBe(7);
    expect(run.stdout.trim()).toBe(String(stdin.byteLength));
    expect(existsSync(staged.remotePath)).toBe(false);
  });

  test("chunksOnStdin sends each chunk beside the command, so a chunk can pass Linux's 128 KiB argument limit", async () => {
    const tmpDir = scratchDir();
    const stdin = randomBytes(700_001);
    const uploads: Array<{ command: string; stdin: string }> = [];
    const exec: GuestExec = async (command, options) => {
      if (options.stdin !== undefined) uploads.push({ command, stdin: options.stdin });
      const proc = Bun.spawnSync(["sh", "-c", command], { stdin: Buffer.from(options.stdin ?? "") });
      return { kind: "ran", exitCode: proc.exitCode, stdout: proc.stdout.toString(), stderr: proc.stderr.toString() };
    };
    const staged = await stageStdinVerified({
      exec,
      stdin,
      instanceId: "inst",
      key: "k1",
      resource: "m1",
      label: "forge-test",
      chunkBytes: 300 * 1024,
      chunksOnStdin: true,
      tmpDir,
    });
    if (staged.kind !== "staged") throw new Error("expected staged");
    expect(readFileSync(staged.remotePath).equals(stdin)).toBe(true);
    expect(uploads.map((u) => Buffer.from(u.stdin, "base64").byteLength).sort()).toEqual([307_200, 307_200, 85_601]);
    expect(uploads.every((u) => u.command.length < 200)).toBe(true);
  });

  test("the provider's own file API carries all of the stdin in one request, and one check follows", async () => {
    const tmpDir = scratchDir();
    const stdin = randomBytes(700_001);
    const calls: ExecCall[] = [];
    const staged = await stageStdinVerified({
      exec: shExec(calls),
      upload: async (path, bytes) => writeFileSync(path, bytes),
      stdin,
      instanceId: "inst",
      key: "k-up",
      resource: "m1",
      label: "forge-test",
      tmpDir,
    });
    if (staged.kind !== "staged") throw new Error("expected staged");
    expect(readFileSync(staged.remotePath).equals(stdin)).toBe(true);
    expect(calls.map((c) => c.tag)).toEqual(["stdin-file", "stdin-check"]);
    expect(statSync(staged.remotePath).mode & 0o777).toBe(0o600);
  });

  test("an upload that fails, or that stores something else, falls back to chunks", async () => {
    for (const upload of [
      async () => {
        throw new Error("HTTP 404");
      },
      async (path: string, bytes: Uint8Array) => writeFileSync(path, bytes.subarray(1)),
    ]) {
      const tmpDir = scratchDir();
      const stdin = randomBytes(60_000);
      const staged = await stageStdinVerified({
        exec: shExec(),
        upload,
        stdin,
        instanceId: "inst",
        key: "k-up-fails",
        resource: "m1",
        label: "forge-test",
        tmpDir,
      });
      if (staged.kind !== "staged") throw new Error("expected staged");
      expect(readFileSync(staged.remotePath).equals(stdin)).toBe(true);
      expect(readdirSync(tmpDir).length).toBe(1);
    }
  });

  test("a provider that is rate limiting is not sent tens of chunks instead", async () => {
    const tmpDir = scratchDir();
    const calls: ExecCall[] = [];
    const sh = shExec(calls);
    const err = await caught(
      stageStdinVerified({
        exec: async (command, options) => {
          if (options.tag === "stdin-check") throw rateLimitedRefusal("HTTP 429");
          return sh(command, options);
        },
        upload: async (path, bytes) => writeFileSync(path, bytes),
        stdin: randomBytes(60_000),
        instanceId: "inst",
        key: "k-up-429",
        resource: "m1",
        label: "forge-test",
        tmpDir,
      }),
    );
    expect((err as Refusal).reason).toBe(SW_PROVIDER_RATE_LIMITED);
    expect(calls.map((c) => c.tag)).toEqual(["stdin-file", "stdin-clean"]);
    expect(readdirSync(tmpDir)).toEqual([]);
  });

  test("native upload throwing 429, 404, or 401 cleans up uploadPath and does not fall back to chunks", async () => {
    for (const [reason, thrown] of [
      [SW_PROVIDER_RATE_LIMITED, rateLimitedRefusal("HTTP 429")],
      [Reason.SW_PROVIDER_TARGET_ABSENT, new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, "HTTP 404")],
      [Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "HTTP 401")],
    ] as const) {
      const tmpDir = scratchDir();
      const calls: ExecCall[] = [];
      const err = await caught(
        stageStdinVerified({
          exec: shExec(calls),
          upload: async () => {
            throw thrown;
          },
          stdin: randomBytes(60_000),
          instanceId: "inst",
          key: `k-up-${reason}`,
          resource: "m1",
          label: "forge-test",
          tmpDir,
        }),
      );
      expect((err as Refusal).reason).toBe(reason);
      expect(calls.map((c) => c.tag)).toEqual(["stdin-file", "stdin-clean"]);
      expect(readdirSync(tmpDir)).toEqual([]);
    }
  });

  test("stdin-file throwing 429, 404, or 401 does not call stdin-clean or fall back to chunks", async () => {
    for (const [reason, thrown] of [
      [SW_PROVIDER_RATE_LIMITED, rateLimitedRefusal("HTTP 429")],
      [Reason.SW_PROVIDER_TARGET_ABSENT, new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, "HTTP 404")],
      [Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "HTTP 401")],
    ] as const) {
      const tmpDir = scratchDir();
      const tags: string[] = [];
      let uploadCalled = false;
      const err = await caught(
        stageStdinVerified({
          exec: async (_command, options) => {
            tags.push(options.tag);
            throw thrown;
          },
          upload: async () => {
            uploadCalled = true;
          },
          stdin: randomBytes(60_000),
          instanceId: "inst",
          key: `k-file-${reason}`,
          resource: "m1",
          label: "forge-test",
          tmpDir,
        }),
      );
      expect((err as Refusal).reason).toBe(reason);
      expect(uploadCalled).toBe(false);
      expect(tags).toEqual(["stdin-file"]);
    }
  });

  test("unlink-and-rename upload servers leaving mode 0644 are tightened to 0600 by stdin-check", async () => {
    const tmpDir = scratchDir();
    const stdin = randomBytes(60_000);
    const staged = await stageStdinVerified({
      exec: shExec(),
      upload: async (path, bytes) => {
        rmSync(path, { force: true });
        writeFileSync(path, bytes, { mode: 0o644 });
      },
      stdin,
      instanceId: "inst",
      key: "k-up-mode",
      resource: "m1",
      label: "forge-test",
      tmpDir,
    });
    if (staged.kind !== "staged") throw new Error("expected staged");
    expect(statSync(staged.remotePath).mode & 0o777).toBe(0o600);
  });

  test("a cancelled upload removes what it stored and sends no chunks", async () => {
    const tmpDir = scratchDir();
    const calls: ExecCall[] = [];
    const ac = new AbortController();
    const err = await caught(
      stageStdinVerified({
        exec: shExec(calls),
        upload: async (path, bytes) => {
          writeFileSync(path, bytes);
          ac.abort(new Error("stop"));
          throw new Error("aborted");
        },
        stdin: randomBytes(60_000),
        instanceId: "inst",
        key: "k-up-abort",
        resource: "m1",
        label: "forge-test",
        signal: ac.signal,
        tmpDir,
      }),
    );
    expect(err).toBeInstanceOf(Error);
    expect(calls.map((c) => c.tag)).toEqual(["stdin-file", "stdin-clean"]);
    expect(readdirSync(tmpDir)).toEqual([]);
  });

  test("a corrupted chunk is refused with SW_PROVIDER_FAILED and every staged file is removed", async () => {
    const tmpDir = scratchDir();
    const calls: ExecCall[] = [];
    const real = shExec(calls);
    const corrupting: GuestExec = (command, options) =>
      // Truncate one chunk in flight: the size and the digest both differ.
      real(options.tag === "stdin-1" ? command.replace(/'[A-Za-z0-9+/=]{16}/, "'") : command, options);
    const ac = new AbortController();
    const err = await caught(
      stageStdinVerified({
        exec: corrupting,
        stdin: randomBytes(40_000),
        instanceId: "inst",
        key: "k-corrupt",
        resource: "m-corrupt",
        label: "forge-test",
        chunkBytes: 16 * 1024,
        signal: ac.signal,
        tmpDir,
      }),
    );
    expect(err).toBeInstanceOf(Refusal);
    const refusal = err as Refusal;
    expect(refusal.reason).toBe(Reason.SW_PROVIDER_FAILED);
    expect(refusal.action).toBe("exec");
    expect(refusal.resource).toBe("m-corrupt");
    expect(refusal.message).toContain("failed to assemble and verify staged stdin on m-corrupt (exit 125)");
    expect(refusal.message).toContain("forge-test: staged stdin integrity mismatch");
    const clean = calls[calls.length - 1]!;
    expect(clean.tag).toBe("stdin-clean");
    expect(clean.signal).toBeUndefined();
    expect(readdirSync(tmpDir)).toEqual([]);
  });

  test("a failed chunk upload is OutcomeUnknown and still cleans up", async () => {
    const tmpDir = scratchDir();
    const calls: ExecCall[] = [];
    const real = shExec(calls);
    const err = await caught(
      stageStdinVerified({
        exec: (command, options) => real(options.tag === "stdin-0" ? "echo disk full >&2; exit 28" : command, options),
        stdin: randomBytes(20_000),
        instanceId: "inst",
        key: "k-fail",
        resource: "m1",
        label: "forge-test",
        chunkBytes: 16 * 1024,
        concurrency: 1,
        tmpDir,
      }),
    );
    expect(err).toBeInstanceOf(OutcomeUnknown);
    expect((err as Error).message).toContain("failed to stage stdin chunk 0 on m1 (exit 28): disk full");
    expect(calls.map((c) => c.tag)).toEqual(["stdin-prep", "stdin-0", "stdin-clean"]);
    expect(readdirSync(tmpDir)).toEqual([]);
  });

  test("after one chunk fails, no sibling starts another chunk and cleanup runs last", async () => {
    const tags: string[] = [];
    let inFlight = 0;
    let inFlightAtClean = -1;
    let releaseSibling!: () => void;
    const siblingGate = new Promise<void>((resolve) => {
      releaseSibling = resolve;
    });
    const err = await caught(
      stageStdinVerified({
        exec: async (_command, options) => {
          tags.push(options.tag);
          if (options.tag === "stdin-clean") {
            inFlightAtClean = inFlight;
            return { kind: "ran", exitCode: 0, stdout: "", stderr: "" };
          }
          if (!options.tag.startsWith("stdin-") || options.tag === "stdin-prep") {
            return { kind: "ran", exitCode: 0, stdout: "", stderr: "" };
          }
          inFlight++;
          if (options.tag === "stdin-0") {
            // Chunk 0 fails while chunk 1 is still uploading. The sibling is released by a
            // timer, which cannot run before the failure has propagated through the pending
            // microtasks: the ordering does not depend on how long anything takes.
            setTimeout(releaseSibling, 0);
          } else {
            await siblingGate;
          }
          inFlight--;
          return { kind: "ran", exitCode: options.tag === "stdin-0" ? 28 : 0, stdout: "", stderr: "disk full" };
        },
        stdin: randomBytes(60),
        instanceId: "inst",
        key: "k",
        resource: "m1",
        label: "forge-test",
        chunkBytes: 10,
        concurrency: 2,
      }),
    );
    expect((err as Error).message).toContain("failed to stage stdin chunk 0 on m1 (exit 28)");
    // Give a runaway sibling time to show itself.
    await tick(60);
    expect(tags).toEqual(["stdin-prep", "stdin-0", "stdin-1", "stdin-clean"]);
    expect(inFlightAtClean).toBe(0);
  });

  test("empty stdin stages an empty verified file", async () => {
    const tmpDir = scratchDir();
    const staged = await stageStdinVerified({
      exec: shExec(),
      stdin: new Uint8Array(0),
      instanceId: "inst",
      key: "k-empty",
      resource: "m1",
      label: "forge-test",
      tmpDir,
    });
    if (staged.kind !== "staged") throw new Error("expected staged");
    expect(staged.bytes).toBe(0);
    expect(staged.digest).toBe(sha256Hex(new Uint8Array(0)));
    expect(readFileSync(staged.remotePath).byteLength).toBe(0);
    expect(readdirSync(tmpDir)).toHaveLength(1);
  });

  test("part names keep one width, so glob order stays numeric past 999999 parts", () => {
    expect(stagedPartName(0, 1)).toBe("p000000");
    expect(stagedPartName(41, 1_000_000)).toBe("p000041");
    expect(stagedPartName(999_999, 1_000_000)).toBe("p999999");
    const names = [0, 99_999, 100_000, 100_001, 999_999, 1_000_000].map((part) => stagedPartName(part, 1_000_001));
    expect(names[0]).toBe("p0000000");
    expect(new Set(names.map((name) => name.length)).size).toBe(1);
    expect([...names].sort()).toEqual(names);
  });

  test("a failed prep is OutcomeUnknown before anything is staged", async () => {
    const calls: ExecCall[] = [];
    const err = await caught(
      stageStdinVerified({
        exec: async (command, options) => {
          calls.push({ command, ...options });
          return { kind: "ran", exitCode: 1, stdout: "", stderr: "read-only file system\n" };
        },
        stdin: randomBytes(10),
        instanceId: "inst",
        key: "k",
        resource: "m1",
        label: "forge-test",
      }),
    );
    expect(err).toBeInstanceOf(OutcomeUnknown);
    expect((err as Error).message).toContain("failed to prepare stdin staging dir on m1 (exit 1): read-only file system");
    expect(calls.map((c) => c.tag)).toEqual(["stdin-prep"]);
  });

  test("a sandbox that stops mid-staging is reported as not running, at any step", async () => {
    for (const stopAt of ["stdin-prep", "stdin-1", "stdin-cat"]) {
      const tags: string[] = [];
      const result = await stageStdinVerified({
        exec: async (_command, options) => {
          tags.push(options.tag);
          if (options.tag === stopAt) return { kind: "not_running", state: State.stopped() };
          return { kind: "ran", exitCode: 0, stdout: "", stderr: "" };
        },
        stdin: randomBytes(100),
        instanceId: "inst",
        key: "k",
        resource: "m1",
        label: "forge-test",
        chunkBytes: 40,
        concurrency: 1,
      });
      expect(result).toEqual({ kind: "not_running", state: State.stopped() });
      expect(tags).not.toContain("stdin-clean");
      expect(tags[tags.length - 1]).toBe(stopAt);
    }
  });

  test("an abort mid-staging stops uploading and cleans up without the caller's signal", async () => {
    const ac = new AbortController();
    const calls: ExecCall[] = [];
    const err = await caught(
      stageStdinVerified({
        exec: async (command, options) => {
          calls.push({ command, ...options });
          if (options.tag === "stdin-0") ac.abort();
          return { kind: "ran", exitCode: 0, stdout: "", stderr: "" };
        },
        stdin: randomBytes(100),
        instanceId: "inst",
        key: "k",
        resource: "m-abort",
        label: "forge-test",
        chunkBytes: 10,
        concurrency: 1,
        signal: ac.signal,
      }),
    );
    expect(err).toBeInstanceOf(OutcomeUnknown);
    expect((err as Error).message).toContain("stdin staging aborted on m-abort");
    expect(calls.map((c) => c.tag)).toEqual(["stdin-prep", "stdin-0", "stdin-clean"]);
    expect(calls[2]!.signal).toBeUndefined();
    expect(calls[2]!.command).toContain("rm -rf");
  });

  test("a cleanup failure never masks the original error", async () => {
    const err = await caught(
      stageStdinVerified({
        exec: async (_command, options) => {
          if (options.tag === "stdin-clean") throw new Error("cleanup transport died");
          if (options.tag === "stdin-0") return { kind: "ran", exitCode: 9, stdout: "", stderr: "original" };
          return { kind: "ran", exitCode: 0, stdout: "", stderr: "" };
        },
        stdin: randomBytes(10),
        instanceId: "inst",
        key: "k",
        resource: "m1",
        label: "forge-test",
      }),
    );
    expect((err as Error).message).toContain("(exit 9): original");
  });

  test("validates chunking options and the label up front", async () => {
    const exec: GuestExec = async () => ({ kind: "ran", exitCode: 0, stdout: "", stderr: "" });
    const base = { exec, stdin: randomBytes(4), instanceId: "i", key: "k", resource: "m", label: "forge-test" };
    expect(await caught(stageStdinVerified({ ...base, chunkBytes: 0 }))).toBeInstanceOf(RangeError);
    expect(await caught(stageStdinVerified({ ...base, concurrency: 0 }))).toBeInstanceOf(RangeError);
    expect(await caught(stageStdinVerified({ ...base, label: "bad label" }))).toBeInstanceOf(RangeError);
  });

  test("verifyStagedFile accepts a matching file and removes a mismatched one", async () => {
    const dir = scratchDir();
    const good = join(dir, "good with 'quote");
    const payload = randomBytes(5_000);
    writeFileSync(good, payload);
    const verdict = await verifyStagedFile({
      exec: shExec(),
      resource: "m1",
      remotePath: good,
      expectedBytes: payload.byteLength,
      expectedSha256: sha256Hex(payload),
      label: "forge-test",
    });
    expect(verdict).toEqual({ kind: "verified", bytes: 5_000, sha256: sha256Hex(payload) });
    expect(existsSync(good)).toBe(true);

    // Right size, wrong digest.
    const flipped = Buffer.from(payload);
    flipped[100] = flipped[100]! ^ 0xff;
    const bad = join(dir, "bad");
    writeFileSync(bad, flipped);
    const calls: ExecCall[] = [];
    const err = await caught(
      verifyStagedFile({
        exec: shExec(calls),
        resource: "m1",
        tag: "verify",
        timeoutSeconds: 12,
        remotePath: bad,
        expectedBytes: payload.byteLength,
        expectedSha256: sha256Hex(payload),
        label: "forge-test",
      }),
    );
    expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
    expect((err as Error).message).toContain(`bytes=5000 (expected 5000), sha256=${sha256Hex(flipped)}`);
    expect(existsSync(bad)).toBe(false);
    expect([calls[0]!.tag, calls[0]!.timeoutSeconds]).toEqual(["verify", 12]);

    // Right content prefix, wrong size.
    const short = join(dir, "short");
    writeFileSync(short, payload.subarray(0, 4_999));
    const errShort = await caught(
      verifyStagedFile({
        exec: shExec(),
        resource: "m1",
        remotePath: short,
        expectedBytes: payload.byteLength,
        expectedSha256: sha256Hex(payload),
        label: "forge-test",
      }),
    );
    expect((errShort as Error).message).toContain("bytes=4999 (expected 5000)");
    expect(existsSync(short)).toBe(false);
  });

  test("verifyStagedFile re-checks the reported values instead of trusting exit 0", async () => {
    const want = sha256Hex(Buffer.from("abc"));
    const base = { resource: "m1", remotePath: "/tmp/x", expectedBytes: 3, expectedSha256: want, label: "forge-test" };
    const reply = (stdout: string): GuestExec => async () => ({ kind: "ran", exitCode: 0, stdout, stderr: "" });

    const wrongSha = await caught(verifyStagedFile({ ...base, exec: reply(`BYTES=3\nSHA=${"0".repeat(64)}\n`) }));
    expect((wrongSha as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
    expect((wrongSha as Error).message).toContain("staged stdin verification mismatch on m1");

    const wrongBytes = await caught(verifyStagedFile({ ...base, exec: reply(`BYTES=4\nSHA=${want}\n`) }));
    expect((wrongBytes as Error).message).toContain("got 4 bytes");

    const silent = await caught(verifyStagedFile({ ...base, exec: reply("") }));
    expect((silent as Error).message).toContain("got missing bytes / sha256=missing");

    expect(await verifyStagedFile({ ...base, exec: reply(`BYTES=3\nSHA=${want.toUpperCase()}\n`) })).toEqual({
      kind: "verified",
      bytes: 3,
      sha256: want,
    });
    expect(
      await verifyStagedFile({ ...base, exec: async () => ({ kind: "not_running", state: State.paused("paused") }) }),
    ).toEqual({ kind: "not_running", state: State.paused("paused") });
  });

  test("a guest with neither sha256sum nor shasum fails closed and removes the file", async () => {
    const bin = scratchDir();
    for (const tool of ["cat", "wc", "tr", "rm"]) {
      const resolved = Bun.which(tool);
      if (!resolved) throw new Error(`test needs ${tool}`);
      symlinkSync(resolved, join(bin, tool));
    }
    const file = join(scratchDir(), "payload");
    writeFileSync(file, "abc");
    const err = await caught(
      verifyStagedFile({
        exec: shExec(undefined, { PATH: bin }),
        resource: "m1",
        remotePath: file,
        expectedBytes: 3,
        expectedSha256: sha256Hex(Buffer.from("abc")),
        label: "forge-test",
      }),
    );
    expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
    expect((err as Error).message).toContain("(exit 127): forge-test: neither sha256sum nor shasum available");
    expect(existsSync(file)).toBe(false);
  });

  test("the run wrapper refuses a file tampered with after staging", async () => {
    const file = join(scratchDir(), "staged");
    writeFileSync(file, "tampered");
    const ran = await shExec()(
      buildStagedStdinRunCommand({
        remotePath: file,
        sha256: sha256Hex(Buffer.from("original")),
        command: "cat",
        label: "forge-daytona",
        mismatchText: "stdin checksum mismatch",
      }),
      { tag: "run", timeoutSeconds: 10 },
    );
    if (ran.kind !== "ran") throw new Error("expected ran");
    expect(ran.exitCode).toBe(125);
    expect(ran.stdout).toBe("");
    expect(ran.stderr).toContain("forge-daytona: stdin checksum mismatch");
    expect(existsSync(file)).toBe(false);
  });
});

describe("staged command script", () => {
  // 150 000 bytes: more than Linux lets one exec argument carry (128 KiB), so this command
  // cannot be sent to a guest as a single `sh -c` argument.
  const big = "a".repeat(150_000);
  const bigCommand = `printf '%s' '${big}' | wc -c | tr -d ' '; echo "it's stderr" >&2; exit 7`;

  test("a command too large for one exec argument is staged, run by the launcher and removed", async () => {
    const tmpDir = scratchDir();
    const calls: ExecCall[] = [];
    const exec = shExec(calls);
    // Linux caps a single exec argument at MAX_ARG_STRLEN (128 KiB), whereas macOS enforces
    // total ARG_MAX (1 MiB) without a 128 KiB single-argument limit.
    const overArgMax = process.platform === "darwin" ? `: '${"a".repeat(1_100_000)}'` : bigCommand;
    expect(await caught(exec(overArgMax, { tag: "inline", timeoutSeconds: 10 }))).toBeInstanceOf(Error);

    const staged = await stageStdinVerified({
      exec,
      stdin: Buffer.from(bigCommand),
      instanceId: "inst",
      key: "k-script",
      resource: "m1",
      label: "forge-boat",
      tmpDir,
    });
    if (staged.kind !== "staged") throw new Error("expected staged");
    const launcher = buildStagedScriptRunCommand({ remotePath: staged.remotePath, sha256: staged.digest, label: "forge-boat" });
    expect(Buffer.byteLength(launcher)).toBeLessThan(1024);
    const ran = await exec(launcher, { tag: "run", timeoutSeconds: 10 });
    expect(ran).toEqual({ kind: "ran", exitCode: 7, stdout: "150000\n", stderr: "it's stderr\n" });
    expect(readdirSync(tmpDir)).toEqual([]);
    // No single command sent to the guest came near the 128 KiB ceiling.
    for (const call of calls.slice(1)) expect(Buffer.byteLength(call.command)).toBeLessThan(70 * 1024);
  });

  test("the launcher runs in a subshell, so a wrapper around it still cleans up and keeps the status", async () => {
    const dir = scratchDir();
    const script = join(dir, "script");
    const stdinFile = join(dir, "stdin");
    writeFileSync(script, "tr a-z A-Z; exit 9");
    writeFileSync(stdinFile, "fed on stdin\n");
    const ran = await shExec()(
      buildStagedStdinRunCommand({
        remotePath: stdinFile,
        sha256: sha256Hex(Buffer.from("fed on stdin\n")),
        command: buildStagedScriptRunCommand({ remotePath: script, sha256: sha256Hex(Buffer.from("tr a-z A-Z; exit 9")), label: "forge-boat" }),
        label: "forge-boat",
      }),
      { tag: "run", timeoutSeconds: 10 },
    );
    expect(ran).toEqual({ kind: "ran", exitCode: 9, stdout: "FED ON STDIN\n", stderr: "" });
    expect(readdirSync(dir)).toEqual([]);
  });

  test("the launcher refuses a script tampered with after staging, and refuses unsafe inputs", async () => {
    const dir = scratchDir();
    const script = join(dir, "script");
    writeFileSync(script, "echo tampered");
    const ran = await shExec()(
      buildStagedScriptRunCommand({ remotePath: script, sha256: sha256Hex(Buffer.from("echo original")), label: "forge-boat" }),
      { tag: "run", timeoutSeconds: 10 },
    );
    expect(ran).toEqual({ kind: "ran", exitCode: 125, stdout: "", stderr: "forge-boat: staged command checksum mismatch\n" });
    expect(existsSync(script)).toBe(false);
    expect(() => buildStagedScriptRunCommand({ remotePath: script, sha256: "nothex", label: "forge-boat" })).toThrow(RangeError);
    expect(() => buildStagedScriptRunCommand({ remotePath: script, sha256: sha256Hex(Buffer.from("x")), label: "bad label'" })).toThrow(RangeError);
  });
});

describe("generated commands under dash, bash and busybox ash", () => {
  // bash is the shell these tests exist for; dash and busybox ash are covered where installed.
  test("bash is here to test against", () => {
    expect(guestShells.map((s) => s.name)).toContain("bash");
  });

  for (const shell of guestShells) {
    // Neon review finding 1: the launcher starts with `(`, and the detached runner wrapped it
    // as `(launcher)`. bash read the `((` as arithmetic and never ran the staged command.
    test(`${shell.name}: a staged command runs detached`, async () => {
      const tmpDir = scratchDir();
      const script = join(scratchDir(), "script");
      const text = `echo "from the script"; echo "to stderr" >&2; exit 7`;
      writeFileSync(script, text);
      const io = collector();
      const result = await runDetachedWithDrain({
        instanceId: "inst",
        resource: "m1",
        pollIntervalMs: 20,
        exec: shellExec(shell.binDir),
        key: `k-staged-${shell.name}`,
        tmpDir,
        timeoutMs: 20_000,
        output: io.writer,
        command: buildStagedScriptRunCommand({ remotePath: script, sha256: sha256Hex(Buffer.from(text)), label: "forge-boat" }),
      });
      expect(result).toEqual({ kind: "exited", status: 7 });
      expect(io.out()).toBe("from the script\n");
      expect(io.err()).toBe("to stderr\n");
      expect(existsSync(script)).toBe(false);
      expect(readdirSync(tmpDir)).toEqual([]);
    });

    test(`${shell.name}: a detached command may start with a subshell and end in a comment`, async () => {
      for (const [command, out, status] of [
        ["(echo sub; exit 3)", "sub\n", 3],
        ["((1 + 1)) && echo the-arithmetic-command-still-works", "the-arithmetic-command-still-works\n", 0],
        ["echo hi # a comment that must not swallow the closing parenthesis", "hi\n", 0],
      ] as const) {
        // busybox ash and dash have no `((` arithmetic command of their own to run.
        if (command.startsWith("((") && shell.name !== "bash") continue;
        const tmpDir = scratchDir();
        const io = collector();
        const result = await runDetachedWithDrain({
          instanceId: "inst",
          resource: "m1",
          pollIntervalMs: 20,
          exec: shellExec(shell.binDir),
          key: `k-shape-${shell.name}`,
          tmpDir,
          timeoutMs: 20_000,
          output: io.writer,
          command,
        });
        expect(result).toEqual({ kind: "exited", status });
        expect(io.out()).toBe(out);
      }
    });

    // Neon review finding 8.
    test(`${shell.name}: the launcher runs the staged text byte for byte`, async () => {
      const run = async (text: string) => {
        const script = join(scratchDir(), "script");
        writeFileSync(script, text);
        return shellExec(shell.binDir)(
          buildStagedScriptRunCommand({ remotePath: script, sha256: sha256Hex(Buffer.from(text)), label: "forge-boat" }),
          { tag: "run", timeoutSeconds: 10 },
        );
      };
      // A trailing backslash-newline is a line continuation; stripped of its newline it would print a backslash.
      expect(await run("echo hi \\\n")).toEqual({ kind: "ran", exitCode: 0, stdout: "hi\n", stderr: "" });
      // Trailing newlines are kept, so a here-document's last line still ends.
      expect(await run("cat <<EOF\nline\nEOF\n\n\n")).toEqual({ kind: "ran", exitCode: 0, stdout: "line\n", stderr: "" });
      // A text that starts with `-` is a command to look up, not an option of eval.
      const dashed = await run("-n");
      if (dashed.kind !== "ran") throw new Error("expected ran");
      expect(dashed.exitCode).toBe(127);
      expect(dashed.stdout).toBe("");
    });
  }
});

describe("runDetachedWithDrain", () => {
  const base = { instanceId: "inst", resource: "m1", pollIntervalMs: 20 };

  test("streams both streams, drains everything after exit and reports the status", async () => {
    const tmpDir = scratchDir();
    const io = collector();
    const calls: ExecCall[] = [];
    const result = await runDetachedWithDrain({
      ...base,
      exec: shExec(calls),
      key: "k-ok",
      tmpDir,
      timeoutMs: 20_000,
      readSliceBytes: 4_096,
      output: io.writer,
      // 30 000 bytes of stdout: far more than one 4 KiB poll slice, so the tail must be drained.
      command: "echo early; echo warn >&2; head -c 30000 /dev/zero | tr '\\0' 'x'; echo; echo done; exit 3",
    });
    expect(result).toEqual({ kind: "exited", status: 3 });
    const out = io.out();
    expect(out.startsWith("early\n")).toBe(true);
    expect(out.endsWith("\ndone\n")).toBe(true);
    expect(out.length).toBe("early\n".length + 30_000 + "\ndone\n".length);
    expect(io.err()).toBe("warn\n");
    expect(calls[0]!.tag).toBe("start");
    expect(calls[calls.length - 1]!.tag).toBe("clean");
    expect(calls.filter((c) => c.tag.startsWith("poll-")).length).toBeGreaterThanOrEqual(8);
    expect(readdirSync(tmpDir)).toEqual([]);
  });

  // Every command of sw dev run takes this path, since its timeout is 15 minutes.
  test("the first polls come soon, and the interval bounds how far the waits grow", async () => {
    const elapsed = async (pollIntervalMs: number, pollsUntilDone: number): Promise<number> => {
      let polls = 0;
      let first = 0;
      let done = 0;
      await runDetachedWithDrain({
        exec: async (_command, options) => {
          if (!options.tag.startsWith("poll-")) return { kind: "ran", exitCode: 0, stdout: "", stderr: "" };
          polls++;
          if (polls === 1) first = performance.now();
          if (polls === pollsUntilDone) done = performance.now();
          return { kind: "ran", exitCode: 0, stdout: `RC=${polls >= pollsUntilDone ? 0 : ""}\nOUT=\nERR=\n`, stderr: "" };
        },
        instanceId: "inst",
        key: "k-ramp",
        resource: "m1",
        timeoutMs: 20_000,
        pollIntervalMs,
        output: collector().writer,
        command: "true",
      });
      return done - first;
    };
    // Waits of 100, 150 and 225 ms, where the interval alone makes 4.5 s.
    expect(await elapsed(1_500, 4)).toBeLessThan(1_500);
    // Seven waits of 20 ms, where unbounded growth makes 3.2 s.
    expect(await elapsed(20, 8)).toBeLessThan(1_500);
  });

  test("jittered poll wait never exceeds pollIntervalMs even when Math.random is 1", async () => {
    const pollIntervalMs = 200;
    const delays: number[] = [];
    const origRandom = Math.random;
    const origSetTimeout = globalThis.setTimeout;
    Math.random = () => 1;
    globalThis.setTimeout = ((fn: (...args: unknown[]) => void, ms?: number, ...args: unknown[]) => {
      if (typeof ms === "number" && ms > 0) delays.push(ms);
      return origSetTimeout(fn, 0, ...args);
    }) as typeof setTimeout;
    try {
      let polls = 0;
      await runDetachedWithDrain({
        exec: async (_command, options) => {
          if (!options.tag.startsWith("poll-")) return { kind: "ran", exitCode: 0, stdout: "", stderr: "" };
          polls++;
          return { kind: "ran", exitCode: 0, stdout: `RC=${polls >= 6 ? 0 : ""}\nOUT=\nERR=\n`, stderr: "" };
        },
        instanceId: "inst",
        key: "k-jitter-cap",
        resource: "m1",
        timeoutMs: 20_000,
        pollIntervalMs,
        output: collector().writer,
        command: "true",
      });
    } finally {
      Math.random = origRandom;
      globalThis.setTimeout = origSetTimeout;
    }
    expect(delays.length).toBe(5);
    expect(delays.every((ms) => ms <= pollIntervalMs)).toBe(true);
    expect(Math.max(...delays)).toBe(pollIntervalMs);
  });

  // Fable-6 finding 5: the launch once carried the command twice, so a command over about
  // 64 KiB overflowed the 128 KiB one exec argument may hold and never started.
  test("a 100 KiB command launches as one sh -c argument, because the launch carries it once", async () => {
    const tmpDir = scratchDir();
    const io = collector();
    const calls: ExecCall[] = [];
    const filler = "b".repeat(100_000);
    const command = `printf '%s' '${filler}' | wc -c | tr -d ' '; exit 4`;
    const result = await runDetachedWithDrain({
      ...base,
      exec: shExec(calls),
      key: "k-big-launch",
      tmpDir,
      timeoutMs: 20_000,
      output: io.writer,
      command,
    });
    expect(result).toEqual({ kind: "exited", status: 4 });
    expect(io.out()).toBe("100000\n");
    const launch = calls[0]!.command;
    expect(launch.split(filler).length - 1).toBe(1);
    expect(Buffer.byteLength(launch)).toBe(detachedLaunchCommandBytes(command, tmpDir));
    expect(Buffer.byteLength(launch)).toBeLessThan(128 * 1024);
    expect(readdirSync(tmpDir)).toEqual([]);
  });

  // Neon re-check finding 1: with no job launched, nothing removed the files staged for it.
  test("files staged for a command are removed when it is never launched", async () => {
    const run = async (signal: AbortSignal | undefined, refuseStart: boolean, staged: string | undefined) => {
      const tags: string[] = [];
      const real = shExec();
      const exec: GuestExec = async (command, options) => {
        tags.push(options.tag);
        if (refuseStart && options.tag === "start") throw rateLimitedRefusal("slow down", { resource: "m1" });
        return real(command, options);
      };
      const err = await caught(
        runDetachedWithDrain({
          ...base,
          exec,
          key: "k-unlaunched",
          tmpDir: scratchDir(),
          timeoutMs: 20_000,
          output: collector().writer,
          signal,
          command: "echo never-runs",
          ...(staged ? { cleanupPaths: [staged] } : {}),
        }),
      );
      return { err, tags };
    };
    const stagedFile = () => {
      const file = join(scratchDir(), "it's staged");
      writeFileSync(file, "staged");
      return file;
    };

    // The launch step is refused: nothing ran, and the staged file goes.
    let file = stagedFile();
    let got = await run(undefined, true, file);
    expect(got.err).toBeInstanceOf(Refusal);
    expect(got.tags).toEqual(["start", "clean-unlaunched"]);
    expect(existsSync(file)).toBe(false);

    // Already cancelled: nothing is launched, and the staged file goes.
    const ac = new AbortController();
    ac.abort(new Error("cancelled"));
    file = stagedFile();
    got = await run(ac.signal, false, file);
    expect(got.err).toBeInstanceOf(OutcomeUnknown);
    expect(got.tags).toEqual(["clean-unlaunched"]);
    expect(existsSync(file)).toBe(false);

    // With nothing staged there is nothing to remove, and no extra call is made.
    expect((await run(undefined, true, undefined)).tags).toEqual(["start"]);
    expect((await run(ac.signal, false, undefined)).tags).toEqual([]);
  });

  test("a timeout kills the job, drains its final output and refuses with SW_PROVIDER_TIMEOUT", async () => {
    const tmpDir = scratchDir();
    const extra = join(tmpDir, "staged-stdin");
    writeFileSync(extra, "x");
    const io = collector();
    const calls: ExecCall[] = [];
    const ac = new AbortController();
    const err = await caught(
      runDetachedWithDrain({
        ...base,
        exec: shExec(calls),
        key: "k-timeout",
        tmpDir,
        timeoutMs: 400,
        output: io.writer,
        signal: ac.signal,
        cleanupPaths: [extra],
        command: "trap 'echo flushed-on-term; echo err-on-term >&2; exit 0' TERM; echo started; while :; do sleep 0.05; done",
      }),
    );
    expect(err).toBeInstanceOf(Refusal);
    expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
    expect((err as Refusal).resource).toBe("m1");
    expect((err as Error).message).toContain("exceeded timeout of 1s");
    expect(io.out()).toContain("started\n");
    expect(io.out()).toContain("flushed-on-term\n");
    expect(io.err()).toContain("err-on-term\n");
    const tail = calls.slice(-3);
    expect(tail.map((c) => c.tag)).toEqual(["timeout-kill", "timeout-drain", "timeout-clean"]);
    // Kill, final drain and cleanup must land even if the caller has gone away.
    expect(tail.every((c) => c.signal === undefined)).toBe(true);
    expect(readdirSync(tmpDir)).toEqual([]);
    // The whole process group is gone, not just the runner shell (dash rejects `kill -- -pgid`).
    const survivors = Bun.spawnSync(["pgrep", "-f", tmpDir]);
    expect(survivors.stdout.toString().trim()).toBe("");
  });

  // macOS and some minimal environments lack setsid(1). Without a process-group fallback,
  // `kill -TERM -"$p"` failed with ESRCH and fell back to `kill -TERM "$p"`, killing only
  // the outer runner shell and leaving child processes running without ever seeing SIGTERM.
  test("a timeout still signals the child process group when setsid is absent (perl, python3, bash set -m under sh, and pure dash fallbacks)", async () => {
    const baseTools = ["sh", "nohup", "rm", "mkdir", "mv", "cat", "sleep", "tail", "head", "base64", "tr"];
    const resolveNativeTool = (tool: string): string | null => {
      for (const candidate of [`/usr/bin/${tool}`, `/bin/${tool}`]) {
        if (existsSync(candidate)) return candidate;
      }
      return Bun.which(tool);
    };
    const makeRestrictedBin = (extraTools: string[]): string => {
      const binDir = scratchDir();
      for (const tool of [...baseTools, ...extraTools]) {
        const found = resolveNativeTool(tool);
        if (found) symlinkSync(found, join(binDir, tool));
      }
      return binDir;
    };

    const cases: Array<{ label: string; shell: string; extra: string[]; requiredTool?: string }> = [
      { label: "perl-fallback", shell: "sh", extra: ["perl"], requiredTool: "perl" },
      { label: "python3-fallback", shell: "sh", extra: ["python3"], requiredTool: "python3" },
      { label: "bash-set-m-under-sh", shell: "sh", extra: ["bash"], requiredTool: "bash" },
      { label: "pure-sh-pgrep-fallback", shell: "sh", extra: ["pgrep", "pkill"], requiredTool: "pgrep" },
    ];

    for (const c of cases) {
      if (c.requiredTool && !resolveNativeTool(c.requiredTool)) continue;
      const binDir = makeRestrictedBin(c.extra);
      const tmpDir = scratchDir();
      const marker = `sw-nosetsid-${c.label}-${randomBytes(4).toString("hex")}`;
      const io = collector();
      const restrictedExec: GuestExec = async (command) => {
        const proc = Bun.spawn([join(binDir, c.shell), "-c", command], {
          stdin: "ignore",
          stdout: "pipe",
          stderr: "pipe",
          env: { ...process.env, PATH: binDir },
        });
        const [stdout, stderr, exitCode] = await Promise.all([
          new Response(proc.stdout).text(),
          new Response(proc.stderr).text(),
          proc.exited,
        ]);
        return { kind: "ran", exitCode, stdout, stderr };
      };

      const err = await caught(
        runDetachedWithDrain({
          ...base,
          exec: restrictedExec,
          key: `k-${c.label}`,
          tmpDir,
          timeoutMs: 400,
          output: io.writer,
          // Spawn a nested `sh -c` child (as boat does for `argv: ["sh", "-c", ...]`) so killing
          // only the outer runner shell would fail to deliver SIGTERM and leave the child alive.
          command: `sh -c "trap 'echo flushed-on-term; echo err-on-term >&2; exit 0' TERM; echo started-ok-${marker}; while true; do sleep 0.05; done"`,
        }),
      );
      expect(err).toBeInstanceOf(Refusal);
      expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
      expect(io.out()).toContain(`started-ok-${marker}\n`);
      expect(io.out()).toContain("flushed-on-term\n");
      expect(io.err()).toContain("err-on-term\n");
      expect(readdirSync(tmpDir)).toEqual([]);
      expect(Bun.spawnSync(["pgrep", "-f", marker]).stdout.toString().trim()).toBe("");
    }
  });

  test("an abort kills and cleans up, and surfaces as OutcomeUnknown", async () => {
    const tmpDir = scratchDir();
    const io = collector();
    const calls: ExecCall[] = [];
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 150);
    const err = await caught(
      runDetachedWithDrain({
        ...base,
        exec: shExec(calls),
        key: "k-abort",
        tmpDir,
        timeoutMs: 20_000,
        output: io.writer,
        signal: ac.signal,
        command: "echo begun; sleep 30",
      }),
    );
    expect(err).toBeInstanceOf(OutcomeUnknown);
    expect((err as Error).message).toContain("command cancelled on m1");
    const abortCalls = calls.filter((c) => c.tag === "abort");
    expect(abortCalls).toHaveLength(1);
    expect(abortCalls[0]!.signal).toBeUndefined();
    expect(calls[calls.length - 1]!.tag).toBe("abort");
    expect(readdirSync(tmpDir)).toEqual([]);
    expect(Bun.spawnSync(["pgrep", "-f", tmpDir]).stdout.toString().trim()).toBe("");
  });

  test("an abort is OutcomeUnknown with exactly one kill-and-cleanup, wherever it lands", async () => {
    const ok = (stdout = ""): GuestExecResult => ({ kind: "ran", exitCode: 0, stdout, stderr: "" });
    const scenario = async (abortOn: (tag: string, ac: AbortController) => void, pollIntervalMs: number) => {
      const ac = new AbortController();
      const tags: string[] = [];
      const err = await caught(
        runDetachedWithDrain({
          ...base,
          pollIntervalMs,
          exec: async (_command, options) => {
            tags.push(options.tag);
            abortOn(options.tag, ac);
            return options.tag.startsWith("poll-") ? ok("RC=\nOUT=\nERR=\n") : ok();
          },
          key: "k",
          timeoutMs: 20_000,
          output: collector().writer,
          signal: ac.signal,
          command: "true",
        }),
      );
      return { err, tags };
    };

    // During the launch step, before the first poll.
    const duringStart = await scenario((tag, ac) => tag === "start" && ac.abort(), 20);
    expect(duringStart.err).toBeInstanceOf(OutcomeUnknown);
    expect(duringStart.tags).toEqual(["start", "abort"]);

    // During the sleep between polls: the raw signal reason must not escape.
    const duringSleep = await scenario((tag, ac) => {
      if (tag === "poll-0") setTimeout(() => ac.abort(), 20);
    }, 5_000);
    expect(duringSleep.err).toBeInstanceOf(OutcomeUnknown);
    expect((duringSleep.err as Error).message).toContain("command cancelled on m1");
    expect(duringSleep.tags).toEqual(["start", "poll-0", "abort"]);

    // During a poll.
    const duringPoll = await scenario((tag, ac) => tag === "poll-1" && ac.abort(), 1);
    expect(duringPoll.err).toBeInstanceOf(OutcomeUnknown);
    expect(duringPoll.tags.filter((t) => t === "abort")).toHaveLength(1);
    expect(duringPoll.tags[duringPoll.tags.length - 1]).toBe("abort");
  });

  test("an abort that makes the launch itself reject still kills and cleans up; a pre-aborted run launches nothing", async () => {
    const ok: GuestExecResult = { kind: "ran", exitCode: 0, stdout: "", stderr: "" };
    // The upstream may have started the job before the aborted request rejected.
    const ac = new AbortController();
    const calls: ExecCall[] = [];
    const err = await caught(
      runDetachedWithDrain({
        ...base,
        exec: async (command, options) => {
          calls.push({ command, ...options });
          if (options.tag === "start") {
            ac.abort(new Error("caller went away"));
            throw ac.signal.reason;
          }
          return ok;
        },
        key: "k",
        timeoutMs: 20_000,
        output: collector().writer,
        signal: ac.signal,
        command: "true",
      }),
    );
    expect(err).toBeInstanceOf(OutcomeUnknown);
    expect(calls.map((c) => c.tag)).toEqual(["start", "abort"]);
    expect(calls[1]!.signal).toBeUndefined();
    expect(calls[1]!.command).toContain("rm -rf");

    const pre = new AbortController();
    pre.abort();
    let execs = 0;
    const errPre = await caught(
      runDetachedWithDrain({
        ...base,
        exec: async () => (execs++, ok),
        key: "k",
        timeoutMs: 20_000,
        output: collector().writer,
        signal: pre.signal,
        command: "true",
      }),
    );
    expect(errPre).toBeInstanceOf(OutcomeUnknown);
    expect((errPre as Error).message).toContain("before it was launched");
    expect(execs).toBe(0);
  });

  test("an abort that lands after a branch already cleaned up does not clean up again", async () => {
    const ok = (stdout = ""): GuestExecResult => ({ kind: "ran", exitCode: 0, stdout, stderr: "" });
    const race = async (pollReply: string, timeoutMs: number, abortOnTag: string) => {
      const ac = new AbortController();
      const tags: string[] = [];
      const err = await caught(
        runDetachedWithDrain({
          ...base,
          pollIntervalMs: 1,
          exec: async (_command, options) => {
            tags.push(options.tag);
            if (options.tag === abortOnTag) ac.abort();
            return options.tag.startsWith("poll-") || options.tag === "timeout-drain" ? ok(pollReply) : ok();
          },
          key: "k",
          timeoutMs,
          output: collector().writer,
          signal: ac.signal,
          command: "true",
        }),
      );
      return { err, tags };
    };

    // The caller cancels while the timeout path is killing the job.
    const timedOut = await race("RC=\nOUT=\nERR=\n", 0, "timeout-kill");
    expect((timedOut.err as Refusal).reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
    expect(timedOut.tags).toEqual(["start", "poll-0", "timeout-kill", "timeout-drain", "timeout-clean"]);

    // The caller cancels while a dead job is being cleaned up.
    const died = await race("RC=DIED\nOUT=\nERR=\n", 20_000, "clean-died");
    expect(died.err).toBeInstanceOf(OutcomeUnknown);
    expect(died.tags).toEqual(["start", "poll-0", "clean-died"]);
  });

  test("a sandbox that is not running at launch is reported, and a failed launch is OutcomeUnknown", async () => {
    const io = collector();
    const notRunning = await runDetachedWithDrain({
      ...base,
      exec: async () => ({ kind: "not_running", state: State.stopped() }),
      key: "k",
      timeoutMs: 1_000,
      output: io.writer,
      command: "true",
    });
    expect(notRunning).toEqual({ kind: "not_running", state: State.stopped() });

    const err = await caught(
      runDetachedWithDrain({
        ...base,
        exec: async () => ({ kind: "ran", exitCode: 2, stdout: "", stderr: "no space left\n" }),
        key: "k",
        timeoutMs: 1_000,
        output: io.writer,
        command: "true",
      }),
    );
    expect(err).toBeInstanceOf(OutcomeUnknown);
    expect((err as Error).message).toContain("failed to launch detached command on m1 (exit 2): no space left");
  });

  test("a job that dies without an exit status, a stopped sandbox and a failed poll are OutcomeUnknown", async () => {
    const ok = (stdout = ""): GuestExecResult => ({ kind: "ran", exitCode: 0, stdout, stderr: "" });
    const run = (poll: () => GuestExecResult, tags: string[]) =>
      caught(
        runDetachedWithDrain({
          ...base,
          exec: async (_command, options) => {
            tags.push(options.tag);
            return options.tag.startsWith("poll-") ? poll() : ok();
          },
          key: "k",
          timeoutMs: 1_000,
          output: collector().writer,
          command: "true",
        }),
      );

    const diedTags: string[] = [];
    const died = await run(() => ok("RC=DIED\nOUT=\nERR=\n"), diedTags);
    expect(died).toBeInstanceOf(OutcomeUnknown);
    expect((died as Error).message).toContain("terminated unexpectedly without recording an exit status");
    expect(diedTags).toEqual(["start", "poll-0", "clean-died"]);

    // The runner shell dying does not prove its children did: the cleanup step must signal
    // the process group as well as remove the job dir, and must not depend on the caller's signal.
    const diedCalls: ExecCall[] = [];
    await caught(
      runDetachedWithDrain({
        ...base,
        exec: async (command, options) => {
          diedCalls.push({ command, ...options });
          return options.tag.startsWith("poll-") ? ok("RC=DIED\nOUT=\nERR=\n") : ok();
        },
        key: "k",
        timeoutMs: 1_000,
        output: collector().writer,
        signal: new AbortController().signal,
        command: "true",
      }),
    );
    const cleanDied = diedCalls.find((c) => c.tag === "clean-died")!;
    expect(cleanDied.command).toContain(`kill -TERM -"$p"`);
    expect(cleanDied.command).toContain(`kill -KILL -"$p"`);
    expect(cleanDied.command).toContain("rm -rf");
    expect(cleanDied.signal).toBeUndefined();

    const stopped = await run(() => ({ kind: "not_running", state: State.stopped() }), []);
    expect((stopped as Error).message).toContain("m1 stopped while detached command was running");

    const failed = await run(() => ({ kind: "ran", exitCode: 1, stdout: "", stderr: "tail: no such file" }), []);
    expect((failed as Error).message).toContain("detached command poll failed (exit 1): tail: no such file");

    const garbage = await run(() => ok("RC=not-a-number\nOUT=\nERR=\n"), []);
    expect(garbage).toBeInstanceOf(OutcomeUnknown);
  });

  test("a poll that reads an empty pid file treats the job as still starting, not dead", async () => {
    const tmpDir = scratchDir();
    const io = collector();
    const real = shExec();
    let emptied = 0;
    const result = await runDetachedWithDrain({
      ...base,
      // Empty the pid file under the first two polls, as a truncating rewrite racing the poll would.
      exec: (command, options) => {
        const jobDir = command.match(/'([^']*\/forge-job-[0-9a-f]+)'/)?.[1];
        if (jobDir && options.tag.startsWith("poll-") && emptied < 2) {
          emptied++;
          return real(`cp '${jobDir}/pid' '${jobDir}/pid.bak'; : > '${jobDir}/pid'; ( ${command} ); mv '${jobDir}/pid.bak' '${jobDir}/pid'`, options);
        }
        return real(command, options);
      },
      key: "k-empty-pid",
      tmpDir,
      timeoutMs: 20_000,
      output: io.writer,
      command: "sleep 0.2; echo survived; exit 4",
    });
    expect(emptied).toBe(2);
    expect(result).toEqual({ kind: "exited", status: 4 });
    expect(io.out()).toBe("survived\n");
  });

  test("the post-exit drain is bounded by maxDrainPolls", async () => {
    const tags: string[] = [];
    const chunk = Buffer.from("x").toString("base64");
    const io = collector();
    const result = await runDetachedWithDrain({
      ...base,
      exec: async (_command, options) => {
        tags.push(options.tag);
        // A guest that never stops producing output must not pin the provider forever.
        return { kind: "ran", exitCode: 0, stdout: options.tag.startsWith("poll-") ? `RC=0\nOUT=${chunk}\nERR=\n` : "", stderr: "" };
      },
      key: "k",
      timeoutMs: 1_000,
      maxDrainPolls: 4,
      output: io.writer,
      command: "true",
    });
    expect(result).toEqual({ kind: "exited", status: 0 });
    expect(tags.filter((t) => t.startsWith("poll-"))).toHaveLength(5);
    expect(io.out()).toBe("xxxxx");
  });
});

interface Box {
  id: string;
  name: string;
  state: string;
  labels?: Record<string, string>;
}

describe("EventualConsistencyCache", () => {
  const NAME_LABEL = "forge.name";

  function setup(
    upstream: Map<string, Box>,
    extra?: { accept?: (box: Box) => boolean; maxEntries?: number; ttlMs?: number; now?: () => number },
  ) {
    const fetches: Array<{ id: string; context: string }> = [];
    const cache = new EventualConsistencyCache<Box, string>({
      idOf: (box) => box.id,
      nameOf: (box) => box.labels?.[NAME_LABEL] ?? box.name,
      labelsOf: (box) => box.labels,
      withLabels: (box, labels) => {
        box.labels = labels;
        return box;
      },
      isGone: (box) => box.state === "destroyed",
      nameLabel: NAME_LABEL,
      fetchById: async (id, context) => {
        fetches.push({ id, context });
        const hit = upstream.get(id);
        return hit ? structuredClone(hit) : undefined;
      },
      ...extra,
    });
    return { cache, fetches };
  }

  test("a list miss falls back to a direct read by cached id and re-applies cached labels", async () => {
    // The direct read lags too: it returns the sandbox without its labels.
    const upstream = new Map<string, Box>([["sb-1", { id: "sb-1", name: "sb-1", state: "started", labels: { fresh: "yes", shared: "new" } }]]);
    const { cache, fetches } = setup(upstream);
    cache.remember({ id: "sb-1", name: "sb-1", state: "creating", labels: { [NAME_LABEL]: "m1", "sw.instance": "inst", shared: "old" } });

    const found = await cache.findByName([], "m1", "exec");
    expect(fetches).toEqual([{ id: "sb-1", context: "exec" }]);
    expect(found?.state).toBe("started");
    expect(found?.labels).toEqual({ [NAME_LABEL]: "m1", "sw.instance": "inst", shared: "new", fresh: "yes" });
  });

  test("the name label falls back to the looked-up name when nothing carries it", async () => {
    const upstream = new Map<string, Box>([["sb-1", { id: "sb-1", name: "m1", state: "started" }]]);
    const { cache } = setup(upstream);
    cache.remember({ id: "sb-1", name: "m1", state: "started" });
    const found = await cache.resolveByName("m1", "start");
    expect(found?.labels).toEqual({ [NAME_LABEL]: "m1" });
    expect(cache.hydrate({ id: "sb-9", name: "x", state: "started" }).labels).toBeUndefined();
  });

  test("a list hit wins without a direct read, and an unknown name is absent without one", async () => {
    const { cache, fetches } = setup(new Map());
    const listed: Box = { id: "sb-2", name: "m2", state: "started" };
    expect(await cache.findByName([listed], "m2", "exec")).toBe(listed);
    expect(await cache.findByName([listed], "m-unknown", "exec")).toBeUndefined();
    expect(fetches).toEqual([]);
  });

  test("a 404 or destroyed direct read forgets the entry", async () => {
    const upstream = new Map<string, Box>([["sb-gone", { id: "sb-gone", name: "m-gone", state: "destroyed" }]]);
    const { cache, fetches } = setup(upstream);
    cache.remember({ id: "sb-404", name: "m-404", state: "started", labels: { a: "1" } });
    cache.remember({ id: "sb-gone", name: "m-gone", state: "started", labels: { a: "1" } });
    expect(await cache.resolveByName("m-404", "x")).toBeUndefined();
    expect(await cache.resolveByName("m-gone", "x")).toBeUndefined();
    expect(cache.size).toBe(0);
    expect(cache.labelsForId("sb-404")).toBeUndefined();
    expect(cache.labelsForId("sb-gone")).toBeUndefined();
    // Forgotten means no further upstream reads for the name.
    expect(await cache.resolveByName("m-404", "x")).toBeUndefined();
    expect(fetches).toHaveLength(2);
  });

  test("a direct read that fails admission is forgotten", async () => {
    const upstream = new Map<string, Box>([["sb-1", { id: "sb-1", name: "m1", state: "started", labels: { owner: "someone-else" } }]]);
    const { cache } = setup(upstream, { accept: (box) => box.labels?.owner === "me" });
    cache.remember({ id: "sb-1", name: "m1", state: "started" });
    expect(await cache.resolveByName("m1", "x")).toBeUndefined();
    expect(cache.idForName("m1")).toBeUndefined();
  });

  test("an id that now carries another name drops only the stale name", async () => {
    const upstream = new Map<string, Box>([["sb-1", { id: "sb-1", name: "sb-1", state: "started", labels: { [NAME_LABEL]: "renamed" } }]]);
    const { cache } = setup(upstream);
    cache.remember({ id: "sb-1", name: "sb-1", state: "started", labels: { [NAME_LABEL]: "m1", keep: "me" } });
    cache.remember({ id: "sb-2", name: "sb-2", state: "started", labels: { [NAME_LABEL]: "m2", keep: "too" } });
    expect(await cache.resolveByName("m1", "x")).toBeUndefined();
    expect(cache.idForName("m1")).toBeUndefined();
    // Nothing points at sb-1 any more, so its labels must not stay for the life of the process.
    expect(cache.labelsForId("sb-1")).toBeUndefined();
    expect([cache.size, cache.idForName("m2")]).toEqual([1, "sb-2"]);
    expect(cache.labelsForId("sb-2")).toEqual({ [NAME_LABEL]: "m2", keep: "too" });
  });

  test("a stale name is dropped without the labels another name for the same id still needs", async () => {
    const upstream = new Map<string, Box>([["sb-1", { id: "sb-1", name: "sb-1", state: "started", labels: { [NAME_LABEL]: "current" } }]]);
    const { cache } = setup(upstream);
    cache.remember({ id: "sb-1", name: "sb-1", state: "started", labels: { [NAME_LABEL]: "stale", keep: "me" } });
    cache.remember({ id: "sb-1", name: "sb-1", state: "started", labels: { [NAME_LABEL]: "current", keep: "me" } });
    expect(await cache.resolveByName("stale", "x")).toBeUndefined();
    expect([cache.idForName("stale"), cache.idForName("current")]).toEqual([undefined, "sb-1"]);
    expect(cache.labelsForId("sb-1")).toEqual({ [NAME_LABEL]: "current", keep: "me" });
  });

  test("remembering a destroyed resource forgets it, and forget by id drops every name for it", () => {
    const { cache } = setup(new Map());
    cache.remember({ id: "sb-1", name: "m1", state: "started", labels: { a: "1" } });
    cache.remember({ id: "sb-1", name: "m1", state: "destroyed" });
    expect(cache.size).toBe(0);
    expect(cache.labelsForId("sb-1")).toBeUndefined();

    cache.remember({ id: "sb-2", name: "alias-a", state: "started", labels: { a: "1" } });
    cache.remember({ id: "sb-2", name: "alias-b", state: "started" });
    cache.remember({ id: "sb-3", name: "other", state: "started" });
    cache.forget(undefined, "sb-2");
    expect([cache.idForName("alias-a"), cache.idForName("alias-b"), cache.idForName("other")]).toEqual([undefined, undefined, "sb-3"]);
    cache.forget("other");
    expect(cache.size).toBe(0);
    // Forgetting by name alone must not strand the id's labels for the life of the process.
    cache.remember({ id: "sb-5", name: "m5", state: "started", labels: { a: "1" } });
    cache.forget("m5");
    expect(cache.labelsForId("sb-5")).toBeUndefined();
    cache.remember({ id: "sb-6", name: "alias-a", state: "started", labels: { a: "1" } });
    cache.remember({ id: "sb-6", name: "alias-b", state: "started" });
    cache.forget("alias-a");
    expect(cache.labelsForId("sb-6")).toEqual({ a: "1" });
    cache.forget("alias-b");
    expect([cache.size, cache.labelsForId("sb-6")]).toEqual([0, undefined]);
    cache.remember({ id: "sb-4", name: "m4", state: "started", labels: { a: "1" } });
    cache.clear();
    expect([cache.size, cache.labelsForId("sb-4")]).toEqual([0, undefined]);
  });

  test("a fetch error propagates and keeps the entry for the retry", async () => {
    const cache = new EventualConsistencyCache<Box>({
      idOf: (box) => box.id,
      nameOf: (box) => box.name,
      labelsOf: (box) => box.labels,
      withLabels: (box, labels) => ({ ...box, labels }),
      fetchById: async () => {
        throw new OutcomeUnknown("exec", "upstream 502");
      },
    });
    cache.remember({ id: "sb-1", name: "m1", state: "started" });
    expect(await caught(cache.resolveByName("m1"))).toBeInstanceOf(OutcomeUnknown);
    expect(cache.idForName("m1")).toBe("sb-1");
  });

  test("labels are copied in and out, and empty labels never erase cached ones", () => {
    const { cache } = setup(new Map());
    const labels = { a: "1" };
    cache.remember({ id: "sb-1", name: "m1", state: "started", labels });
    labels.a = "mutated";
    const copy = cache.labelsForId("sb-1")!;
    expect(copy).toEqual({ a: "1" });
    copy.a = "mutated-again";
    cache.remember({ id: "sb-1", name: "m1", state: "started", labels: {} });
    cache.remember({ id: "sb-1", name: "m1", state: "started" });
    expect(cache.labelsForId("sb-1")).toEqual({ a: "1" });
  });

  test("evicts the least recently remembered name and drops labels nothing points at", () => {
    const { cache } = setup(new Map(), { maxEntries: 2 });
    cache.remember({ id: "sb-1", name: "m1", state: "started", labels: { n: "1" } });
    cache.remember({ id: "sb-2", name: "m2", state: "started", labels: { n: "2" } });
    cache.remember({ id: "sb-1", name: "m1", state: "started" });
    cache.remember({ id: "sb-3", name: "m3", state: "started", labels: { n: "3" } });
    expect([cache.idForName("m1"), cache.idForName("m2"), cache.idForName("m3")]).toEqual(["sb-1", undefined, "sb-3"]);
    expect(cache.labelsForId("sb-2")).toBeUndefined();
    expect(cache.labelsForId("sb-1")).toEqual({ n: "1" });

    // Delete + recreate under the same name: the old id's labels must not linger.
    cache.remember({ id: "sb-1b", name: "m1", state: "started", labels: { n: "1b" } });
    expect(cache.labelsForId("sb-1")).toBeUndefined();
    expect(cache.labelsForId("sb-1b")).toEqual({ n: "1b" });
    expect(() => setup(new Map(), { maxEntries: 0 })).toThrow(RangeError);
  });

  test("an entry past its ttl is dropped without an upstream read; remembering again renews it", async () => {
    let clock = 1_000;
    const upstream = new Map<string, Box>([["sb-1", { id: "sb-1", name: "m1", state: "started" }]]);
    const { cache, fetches } = setup(upstream, { ttlMs: 30_000, now: () => clock });
    const box: Box = { id: "sb-1", name: "m1", state: "started", labels: { a: "1" } };
    cache.remember(box);
    clock += 30_000;
    expect((await cache.resolveByName("m1", "x"))?.id).toBe("sb-1");
    cache.remember(box);
    clock += 30_001;
    expect(await cache.resolveByName("m1", "x")).toBeUndefined();
    expect(fetches).toHaveLength(1);
    expect([cache.size, cache.labelsForId("sb-1")]).toEqual([0, undefined]);
    expect(() => setup(new Map(), { ttlMs: 0 })).toThrow(RangeError);
  });
});
