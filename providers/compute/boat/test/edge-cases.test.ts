/**
 * Fable-6 live findings on boat.dev: a command over about 64 KiB that failed with no typed
 * reason, and a destroy that left a sandbox behind because it was still `archiving`.
 */
import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  OutcomeUnknown,
  Reason,
  Refusal,
  SW_META_INSTANCE,
  type ComputeInstance,
  type HttpResponse,
  type Net,
  type RunOutputWriter,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { COMMAND_INLINE_MAX_BYTES, createBoatProvider, type BoatProviderOptions } from "../src/provider.ts";
import { startMockBoat, type MockBoatOptions, type RunningMockBoat } from "./mock-boat.ts";

const INSTANCE = "boat-edge";
const clock = { now: () => new Date("2026-12-05T00:00:00Z"), isManual: () => false };

type Req = { method: string; path: string; json?: { command?: string }; headers?: Record<string, string> };

function mkResp(status: number, body: unknown): HttpResponse {
  const text = JSON.stringify(body);
  return {
    status,
    headers: [],
    body: new TextEncoder().encode(text),
    text: () => text,
    json: <T = unknown>() => JSON.parse(text) as T,
    header: () => undefined,
  };
}

/** Sends every request to the mock, recording each command, unless `intercept` answers first. */
function mockNet(mock: RunningMockBoat, commands: string[], intercept?: (req: Req) => HttpResponse | undefined): Net {
  return {
    async http(_dest: string, req: Req): Promise<HttpResponse> {
      if (typeof req.json?.command === "string") commands.push(req.json.command);
      const canned = intercept?.(req);
      if (canned) return canned;
      const resp = await fetch(`${mock.baseUrl}${req.path}`, {
        method: req.method,
        headers: {
          Authorization: `Bearer ${mock.token}`,
          ...(req.json !== undefined ? { "Content-Type": "application/json" } : {}),
          ...(req.headers ?? {}),
        },
        body: req.json !== undefined ? JSON.stringify(req.json) : undefined,
        tls: { rejectUnauthorized: false },
      } as RequestInit);
      const buf = new Uint8Array(await resp.arrayBuffer());
      return {
        status: resp.status,
        headers: [],
        body: buf,
        text: () => Buffer.from(buf).toString("utf8"),
        json: <T>() => JSON.parse(Buffer.from(buf).toString("utf8")) as T,
        header: (name: string) => resp.headers.get(name) ?? undefined,
      };
    },
  } as unknown as Net;
}

function fx(key: string, signal: AbortSignal = new AbortController().signal) {
  return { attempt: { operation: `op-${key}`, restart: 0, fence: 1 }, key, daemon: {}, capability: "test", signal };
}

function collect(): { output: RunOutputWriter; out: () => string; err: () => string } {
  const outs: Buffer[] = [];
  const errs: Buffer[] = [];
  return {
    output: {
      stdout: async (c) => void outs.push(Buffer.from(c)),
      stderr: async (c) => void errs.push(Buffer.from(c)),
      truncated: () => {},
    },
    out: () => Buffer.concat(outs).toString("utf8"),
    err: () => Buffer.concat(errs).toString("utf8"),
  };
}

async function caught(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new Error("expected the promise to reject");
}

interface Rig {
  mock: RunningMockBoat;
  inst: ComputeInstance;
  commands: string[];
}

async function withRig(
  setup: { mock?: MockBoatOptions; provider?: BoatProviderOptions; intercept?: (req: Req) => HttpResponse | undefined },
  body: (rig: Rig) => Promise<void>,
): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "boat-edge-"));
  const mock = await startMockBoat(dir, 0, setup.mock);
  try {
    const commands: string[] = [];
    const app = createBoatProvider({ base: mock.baseUrl, detachedPollIntervalMs: 10, deleteSettlePollMs: 5, ...setup.provider });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: mockNet(mock, commands, setup.intercept) });
    await body({ mock, inst, commands });
  } finally {
    await mock.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const owned = { [SW_META_INSTANCE]: INSTANCE };
/** Guest paths the provider staged files at, read back from the commands it sent. */
const stagedPaths = (commands: string[]): string[] => [
  ...new Set(commands.flatMap((c) => c.match(/\/tmp\/forge-(?:stdin|job)-[0-9a-f]{16}/g) ?? [])),
];

describe("provider-boat command size", () => {
  // Two 100 000-byte arguments: each is one the kernel accepts, and together they are a
  // command boat.dev cannot be sent, because it runs a command as one `bash -c` argument.
  const a = "a".repeat(100_000);
  const b = "b".repeat(100_000);
  const bigArgv = ["sh", "-c", 'printf %s "$1$2" | wc -c | tr -d " "; echo "to stderr" >&2; exit 5', "_", a, b];

  test("the mock, like boat.dev, cannot run a 200 KiB command sent as it stands", async () => {
    await withRig({ provider: { commandInlineMaxBytes: 1024 * 1024 } }, async ({ mock, inst }) => {
      mock.seedSandbox({ name: "raw", state: "running", labels: owned });
      const sink = collect();
      const ran = await inst.run!(fx("k-raw"), { machine: "raw", argv: bigArgv, dir: "home", timeoutMs: 20_000, timeoutRaw: "PT20S" }, sink.output);
      expect(ran).toEqual({ kind: "exited", status: 126 });
      expect(sink.err()).toContain("Argument list too long");
    });
  });

  test("a command over the ceiling is staged as a script and returns its own stdout, stderr and status", async () => {
    await withRig({}, async ({ mock, inst, commands }) => {
      mock.seedSandbox({ name: "big", state: "running", labels: owned });
      const sink = collect();
      const ran = await inst.run!(fx("k-big"), { machine: "big", argv: bigArgv, dir: "home", timeoutMs: 20_000, timeoutRaw: "PT20S" }, sink.output);
      expect(ran).toEqual({ kind: "exited", status: 5 });
      expect(sink.out()).toBe("200000\n");
      expect(sink.err()).toBe("to stderr\n");
      // Nothing boat.dev was sent is over the ceiling, and the script is gone.
      expect(commands.length).toBeGreaterThan(4);
      for (const c of commands) expect(Buffer.byteLength(c)).toBeLessThanOrEqual(COMMAND_INLINE_MAX_BYTES);
      expect(Buffer.byteLength(commands[commands.length - 1]!)).toBeLessThan(1024);
      expect(stagedPaths(commands).length).toBeGreaterThan(0);
      for (const p of stagedPaths(commands)) expect(existsSync(p)).toBe(false);
    });
  });

  test("a command and its stdin can both be staged, under step keys that never repeat", async () => {
    await withRig({ provider: { commandStdin: false } }, async ({ mock, inst, commands }) => {
      mock.seedSandbox({ name: "both", state: "running", labels: owned });
      const stdin = new Uint8Array(100 * 1024).map((_, i) => i % 251);
      const sink = collect();
      const ran = await inst.run!(
        fx("k-both"),
        {
          machine: "both",
          argv: ["sh", "-c", 'wc -c | tr -d " "; printf %s "$1$2" | wc -c | tr -d " "', "_", a, b],
          dir: "home",
          timeoutMs: 20_000,
          timeoutRaw: "PT20S",
          stdin,
        },
        sink.output,
      );
      expect(ran).toEqual({ kind: "exited", status: 0 });
      expect(sink.out()).toBe(`${stdin.length}\n200000\n`);
      for (const c of commands) expect(Buffer.byteLength(c)).toBeLessThanOrEqual(COMMAND_INLINE_MAX_BYTES);
      for (const p of stagedPaths(commands)) expect(existsSync(p)).toBe(false);
      const keys = mock.requests().flatMap((r) => (r.method === "POST" && r.path.endsWith("/commands") && r.key ? [r.key] : []));
      expect(new Set(keys).size).toBe(keys.length);
      expect(keys.some((k) => k.startsWith("k-both-script-stdin-"))).toBe(true);
      expect(keys.some((k) => /^k-both-stdin-\d+$/.test(k))).toBe(true);
    });
  });

  test("stdin small enough to inline is staged instead when inlining would pass the ceiling", async () => {
    await withRig({}, async ({ mock, inst, commands }) => {
      mock.seedSandbox({ name: "mid", state: "running", labels: owned });
      const stdin = new Uint8Array(40 * 1024).fill(0x61);
      const sink = collect();
      const ran = await inst.run!(
        fx("k-mid"),
        {
          machine: "mid",
          argv: ["sh", "-c", 'wc -c | tr -d " "; printf %s "$1" | wc -c | tr -d " "', "_", "c".repeat(60_000)],
          dir: "home",
          timeoutMs: 20_000,
          timeoutRaw: "PT20S",
          stdin,
        },
        sink.output,
      );
      expect(ran).toEqual({ kind: "exited", status: 0 });
      expect(sink.out()).toBe(`${stdin.length}\n60000\n`);
      for (const c of commands) expect(Buffer.byteLength(c)).toBeLessThanOrEqual(COMMAND_INLINE_MAX_BYTES);
      expect(commands.some((c) => c.includes("printf '%s'") && c.includes("| base64 -d | {"))).toBe(false);
    });
  });

  // The live failure: `sw fs run` with a 70 000-byte argument failed at a 600 s timeout and
  // ran at 500 s. Over 540 s the command runs detached, and the launch carried it twice.
  test("a 70 000-byte argument runs detached, its launch carrying the command once", async () => {
    await withRig({ provider: { longExecThresholdMs: 1_000 } }, async ({ mock, inst, commands }) => {
      mock.seedSandbox({ name: "det", state: "running", labels: owned });
      const arg = "d".repeat(70_000);
      const sink = collect();
      const ran = await inst.run!(
        fx("k-det"),
        { machine: "det", argv: ["sh", "-c", 'printf %s "$1" | wc -c | tr -d " "; exit 3', "_", arg], dir: "home", timeoutMs: 20_000, timeoutRaw: "PT20S" },
        sink.output,
      );
      expect(ran).toEqual({ kind: "exited", status: 3 });
      expect(sink.out()).toBe("70000\n");
      const launch = commands.find((c) => c.includes("nohup"))!;
      expect(launch.split(arg).length - 1).toBe(1);
      for (const c of commands) expect(Buffer.byteLength(c)).toBeLessThanOrEqual(COMMAND_INLINE_MAX_BYTES);
      for (const p of stagedPaths(commands)) expect(existsSync(p)).toBe(false);
    });
  });

  test("a 200 KiB command also runs detached: it is staged, and the job directory removes the script", async () => {
    await withRig({ provider: { longExecThresholdMs: 1_000 } }, async ({ mock, inst, commands }) => {
      mock.seedSandbox({ name: "detbig", state: "running", labels: owned });
      const sink = collect();
      const ran = await inst.run!(fx("k-detbig"), { machine: "detbig", argv: bigArgv, dir: "home", timeoutMs: 20_000, timeoutRaw: "PT20S" }, sink.output);
      expect(ran).toEqual({ kind: "exited", status: 5 });
      expect(sink.out()).toBe("200000\n");
      expect(sink.err()).toBe("to stderr\n");
      for (const c of commands) expect(Buffer.byteLength(c)).toBeLessThanOrEqual(COMMAND_INLINE_MAX_BYTES);
      expect(stagedPaths(commands).length).toBeGreaterThanOrEqual(2);
      for (const p of stagedPaths(commands)) expect(existsSync(p)).toBe(false);
    });
  });

  test("a command that cannot be brought under the ceiling is refused before it runs, typed, and its staged script removed", async () => {
    // A ceiling below the detached launch's own size: staging cannot help.
    await withRig({ provider: { longExecThresholdMs: 1_000, commandInlineMaxBytes: 1024 } }, async ({ mock, inst, commands }) => {
      mock.seedSandbox({ name: "tiny", state: "running", labels: owned });
      const err = await caught(
        inst.run!(fx("k-tiny"), { machine: "tiny", argv: ["echo", "never-runs"], dir: "home", timeoutMs: 20_000, timeoutRaw: "PT20S" }, collect().output),
      );
      expect(err).toBeInstanceOf(Refusal);
      const refusal = err as Refusal;
      expect(refusal.reason).toBe(Reason.SW_PROVIDER_ACTION_UNSUPPORTED);
      expect(refusal.action).toBe("exec");
      expect(refusal.resource).toBe("tiny");
      expect(refusal.constraint).toBe("exec: one command of at most 1024 bytes");
      expect(refusal.message).toMatch(/^the command for tiny is \d+ bytes once wrapped, and boat\.dev runs at most 1024 bytes as one command; pass large inputs on stdin/);
      expect(commands.some((c) => c.includes("nohup"))).toBe(false);
      expect(commands[commands.length - 1]).toMatch(/^rm -f '\/tmp\/forge-stdin-[0-9a-f]{16}'$/);
      for (const p of stagedPaths(commands)) expect(existsSync(p)).toBe(false);
    });
    expect(() => createBoatProvider({ commandInlineMaxBytes: 100 }).spec.configure({}, { instance: INSTANCE, clock, net: {} as Net })).toThrow(RangeError);
  });

  test("when stdin staging fails after the script was staged, the script is removed and the command never runs", async () => {
    const intercept = (req: Req) =>
      req.headers?.["Idempotency-Key"] === "k-leak-stdin-0" ? mkResp(500, { error: "internal", message: "chunk upload failed" }) : undefined;
    await withRig({ intercept, provider: { commandStdin: false } }, async ({ mock, inst, commands }) => {
      mock.seedSandbox({ name: "leak", state: "running", labels: owned });
      const err = await caught(
        inst.run!(
          fx("k-leak"),
          { machine: "leak", argv: bigArgv, dir: "home", timeoutMs: 20_000, timeoutRaw: "PT20S", stdin: new Uint8Array(100 * 1024) },
          collect().output,
        ),
      );
      expect(err).toBeInstanceOf(OutcomeUnknown);
      const staged = stagedPaths(commands);
      expect(staged).toHaveLength(2);
      for (const p of staged) expect(existsSync(p)).toBe(false);
      expect(commands[commands.length - 1]).toMatch(/^rm -f '\/tmp\/forge-stdin-[0-9a-f]{16}'$/);
      expect(commands.some((c) => c.includes("eval "))).toBe(false);
    });
  });

  // Neon review finding 5.
  test("when boat.dev refuses the command itself before running it, what was staged for it is removed", async () => {
    const intercept = (req: Req) =>
      req.headers?.["Idempotency-Key"] === "k-refused" ? mkResp(429, { error: "rate_limited", message: "slow down" }) : undefined;
    await withRig({ intercept }, async ({ mock, inst, commands }) => {
      mock.seedSandbox({ name: "refused", state: "running", labels: owned });
      const err = await caught(
        inst.run!(fx("k-refused"), { machine: "refused", argv: bigArgv, dir: "home", timeoutMs: 20_000, timeoutRaw: "PT20S" }, collect().output),
      );
      expect(err).toBeInstanceOf(Refusal);
      expect((err as Refusal).reason).toBe("SW_PROVIDER_RATE_LIMITED");
      expect(stagedPaths(commands)).toHaveLength(1);
      for (const p of stagedPaths(commands)) expect(existsSync(p)).toBe(false);
      expect(commands[commands.length - 1]).toMatch(/^rm -f '\/tmp\/forge-stdin-[0-9a-f]{16}'$/);
    });
  });

  // Neon re-check finding 1.
  test("when boat.dev refuses a detached launch, what was staged for the command is removed", async () => {
    const intercept = (req: Req) =>
      req.headers?.["Idempotency-Key"] === "k-norun-start" ? mkResp(429, { error: "rate_limited", message: "slow down" }) : undefined;
    await withRig({ intercept, provider: { longExecThresholdMs: 1_000 } }, async ({ mock, inst, commands }) => {
      mock.seedSandbox({ name: "norun", state: "running", labels: owned });
      const err = await caught(
        inst.run!(fx("k-norun"), { machine: "norun", argv: bigArgv, dir: "home", timeoutMs: 20_000, timeoutRaw: "PT20S" }, collect().output),
      );
      expect(err).toBeInstanceOf(Refusal);
      expect((err as Refusal).reason).toBe("SW_PROVIDER_RATE_LIMITED");
      expect(commands[commands.length - 1]).toMatch(/^rm -f '\/tmp\/forge-stdin-[0-9a-f]{16}';$/);
      for (const p of stagedPaths(commands)) expect(existsSync(p)).toBe(false);
    });
  });

  test("a size refusal from boat.dev itself is typed; any other 4xx stays an unknown outcome", async () => {
    const answers: Array<[number, unknown, "refused" | "unknown"]> = [
      [413, { error: "payload_too_large" }, "refused"],
      [400, { error: "bad_request", message: "command exceeds 65536 bytes" }, "refused"],
      [422, { code: "command_too_long" }, "refused"],
      [400, { error: "bad_request", message: "command/argv is empty" }, "unknown"],
      [422, { error: "unprocessable" }, "unknown"],
      // Neon review finding 7: other refusals that happen to say "exceed" are not about the command's size.
      [400, { error: "bad_request", message: "timeoutSeconds exceeds maximum of 600" }, "unknown"],
      [422, { error: "quota", message: "quota exceeded" }, "unknown"],
      [400, { error: "bad_request", message: "command timeout exceeds the maximum" }, "unknown"],
      // Neon re-check finding 3: a unit written against its number, and "too long" said of a timeout.
      [400, { error: "bad_request", message: "command exceeds 64KB" }, "refused"],
      [422, { error: "unprocessable", message: "payload exceeds 128KiB" }, "refused"],
      [400, { error: "bad_request", message: "argv limit is 65536 chars" }, "refused"],
      [400, { error: "bad_request", message: "command timeout is too long" }, "unknown"],
      [422, { error: "unprocessable", message: "command timeout is too large" }, "unknown"],
    ];
    for (const [status, bodyJson, want] of answers) {
      const net = {
        async http(_dest: string, req: Req): Promise<HttpResponse> {
          if (req.method === "GET") return mkResp(200, { sandboxes: [{ id: "bx_1", name: "m1", state: "running", labels: owned }] });
          return mkResp(status, bodyJson);
        },
      } as unknown as Net;
      const inst = await createBoatProvider({ enableOperationsLedger: true }).spec.configure({}, { instance: INSTANCE, clock, net });
      const err = await caught(
        inst.run!(fx(`k-${status}`), { machine: "m1", argv: ["true"], dir: "home", timeoutMs: 10_000, timeoutRaw: "PT10S" }, collect().output),
      );
      if (want === "refused") {
        expect(err).toBeInstanceOf(Refusal);
        expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_ACTION_UNSUPPORTED);
        expect((err as Refusal).message).toContain(`as too large (HTTP ${status}`);
        expect((err as Refusal).constraint).toBe(`exec: one command of at most ${COMMAND_INLINE_MAX_BYTES} bytes`);
      } else {
        expect(err).toBeInstanceOf(OutcomeUnknown);
      }
    }
  });
});

describe("provider-boat delete of a sandbox that is still archiving", () => {
  const deletes = (mock: RunningMockBoat) => mock.requests().filter((r) => r.method === "DELETE");
  const readsById = (mock: RunningMockBoat, id: string) => mock.requests().filter((r) => r.method === "GET" && r.path === `/sandboxes/${id}`);

  // Fable-6: `SW_PROVIDER_ACTION_UNSUPPORTED (delete): w3-fable6-t0 is archiving`, one destroy in nine.
  test("waits for an archiving sandbox to settle, then deletes it", async () => {
    await withRig({ mock: { archivingReads: 3 } }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_arch", name: "arch", state: "archiving", labels: owned });
      const generation = mock.getSandbox("bx_arch")!.generation;
      const receipt = await inst.delete!(fx("k-arch"), { id: "bx_arch", generation });
      expect(receipt.action).toBe("delete");
      expect(receipt.resource.name).toBe("arch");
      expect(mock.getSandbox("bx_arch")).toBeUndefined();
      expect(readsById(mock, "bx_arch")).toHaveLength(3);
      expect(deletes(mock)).toEqual([{ method: "DELETE", path: "/sandboxes/bx_arch", key: "k-arch" }]);
    });
  });

  test("a sandbox that never settles is refused, typed, once the budget runs out, and no DELETE is sent", async () => {
    await withRig({ provider: { deleteSettleTimeoutMs: 600 } }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_stuck", name: "stuck", state: "archiving", labels: owned });
      const generation = mock.getSandbox("bx_stuck")!.generation;
      const started = Date.now();
      const err = await caught(inst.delete!(fx("k-stuck"), { id: "bx_stuck", generation }));
      expect(Date.now() - started).toBeGreaterThanOrEqual(595);
      expect(err).toBeInstanceOf(Refusal);
      expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_ACTION_UNSUPPORTED);
      expect((err as Refusal).message).toContain("stuck is archiving");
      expect(readsById(mock, "bx_stuck").length).toBeGreaterThan(2);
      expect(deletes(mock)).toEqual([]);
      expect(mock.getSandbox("bx_stuck")?.state).toBe("archiving");
    });
  });

  test("with no budget the old refusal is unchanged: the wait is what removes the zombie", async () => {
    await withRig({ mock: { archivingReads: 1 }, provider: { deleteSettleTimeoutMs: 0 } }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_old", name: "old", state: "archiving", labels: owned });
      const err = await caught(inst.delete!(fx("k-old"), { id: "bx_old", generation: mock.getSandbox("bx_old")!.generation }));
      expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_ACTION_UNSUPPORTED);
      expect(readsById(mock, "bx_old")).toHaveLength(0);
      expect(mock.getSandbox("bx_old")).toBeDefined();
    });
  });

  test("a sandbox removed while it settles is reported absent", async () => {
    let reads = 0;
    const intercept = (req: Req) =>
      req.method === "GET" && req.path === "/sandboxes/bx_gone" && ++reads >= 2 ? mkResp(404, { error: "sandbox_absent" }) : undefined;
    await withRig({ intercept }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_gone", name: "gone", state: "archiving", labels: owned });
      const err = await caught(inst.delete!(fx("k-gone"), { id: "bx_gone", generation: mock.getSandbox("bx_gone")!.generation }));
      expect(err).toBeInstanceOf(Refusal);
      expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_TARGET_ABSENT);
      expect(deletes(mock)).toEqual([]);
    });
  });

  test("a failed read while settling is tried again, and an abort ends the wait as an unknown outcome", async () => {
    let reads = 0;
    const intercept = (req: Req) => {
      if (req.method !== "GET" || req.path !== "/sandboxes/bx_flaky") return undefined;
      reads++;
      if (reads === 1) throw new Error("connection reset");
      return reads === 2 ? mkResp(503, { error: "unavailable" }) : undefined;
    };
    await withRig({ mock: { archivingReads: 1 }, intercept }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_flaky", name: "flaky", state: "archiving", labels: owned });
      const receipt = await inst.delete!(fx("k-flaky"), { id: "bx_flaky", generation: mock.getSandbox("bx_flaky")!.generation });
      expect(receipt.action).toBe("delete");
      expect(reads).toBe(3);
    });
    await withRig({ provider: { deleteSettlePollMs: 20 } }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_abort", name: "abort", state: "archiving", labels: owned });
      const ac = new AbortController();
      setTimeout(() => ac.abort(new Error("operation cancelled")), 50);
      const err = await caught(inst.delete!(fx("k-abort", ac.signal), { id: "bx_abort", generation: mock.getSandbox("bx_abort")!.generation }));
      expect(err).toBeInstanceOf(OutcomeUnknown);
      expect((err as Error).message).toContain("operation cancelled");
      expect(deletes(mock)).toEqual([]);
    });
  });

  test("a delete boat.dev refuses for a sandbox still moving is sent again once it settles, and replay and lookup find it", async () => {
    await withRig({ mock: { archivingReads: 2, deleteConflicts: 1 } }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_busy", name: "busy", state: "stopped", labels: owned });
      const request = { id: "bx_busy", generation: mock.getSandbox("bx_busy")!.generation };
      const receipt = await inst.delete!(fx("k-busy"), request);
      expect(receipt.action).toBe("delete");
      expect(receipt.repeated).toBe(false);
      expect(mock.getSandbox("bx_busy")).toBeUndefined();
      expect(deletes(mock).map((r) => r.key)).toEqual(["k-busy", "k-busy-retry-1"]);

      // The same attempt again: answered from the retry's record, with no new DELETE.
      const replay = await inst.delete!(fx("k-busy"), request);
      expect(replay.repeated).toBe(true);
      expect(replay.resource.name).toBe("busy");
      expect(deletes(mock)).toHaveLength(2);
      const found = await inst.lookup!(fx("k-busy"), { verb: "delete", request });
      expect(found.kind).toBe("completed");
    });
  });

  test("a conflict that outlasts the retries is reported as it came, and a spent budget sends the delete once", async () => {
    let refused = 0;
    const intercept = (req: Req) => (req.method === "DELETE" ? (refused++, mkResp(409, { error: "sandbox_busy", message: "calm is locked" })) : undefined);
    await withRig({ intercept }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_calm", name: "calm", state: "stopped", labels: owned });
      const err = await caught(inst.delete!(fx("k-calm"), { id: "bx_calm", generation: mock.getSandbox("bx_calm")!.generation }));
      expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
      expect((err as Refusal).message).toBe("calm is locked");
      expect(refused).toBe(3);
      expect(readsById(mock, "bx_calm")).toHaveLength(2);
    });
    refused = 0;
    await withRig({ intercept, provider: { deleteSettleTimeoutMs: 0 } }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_once", name: "once", state: "stopped", labels: owned });
      const err = await caught(inst.delete!(fx("k-once"), { id: "bx_once", generation: mock.getSandbox("bx_once")!.generation }));
      expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
      expect(refused).toBe(1);
    });
    await withRig({ mock: { archivingReads: 1, deleteConflicts: 5 } }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_loop", name: "loop", state: "stopped", labels: owned });
      const request = { id: "bx_loop", generation: mock.getSandbox("bx_loop")!.generation };
      const err = await caught(inst.delete!(fx("k-loop"), request));
      expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
      expect((err as Refusal).message).toBe("loop is archiving");
      expect(deletes(mock).map((r) => r.key)).toEqual(["k-loop", "k-loop-retry-1", "k-loop-retry-2"]);
      expect(mock.getSandbox("bx_loop")).toBeDefined();
      // Every send was refused, so lookup reports no delete.
      const found = await inst.lookup!(fx("k-loop"), { verb: "delete", request });
      expect(found.kind).toBe("absent");
    });
  });

  test("named conflicts are never sent again, and a sandbox that changed while settling is not deleted", async () => {
    for (const error of ["sandbox_running", "generation_changed"]) {
      let sent = 0;
      const intercept = (req: Req) => (req.method === "DELETE" ? (sent++, mkResp(409, { error, message: `refused: ${error}` })) : undefined);
      await withRig({ intercept }, async ({ mock, inst }) => {
        mock.seedSandbox({ id: "bx_named", name: "named", state: "stopped", labels: owned });
        const err = await caught(inst.delete!(fx(`k-${error}`), { id: "bx_named", generation: mock.getSandbox("bx_named")!.generation }));
        expect(err).toBeInstanceOf(Refusal);
        expect(sent).toBe(1);
        expect(readsById(mock, "bx_named")).toHaveLength(0);
      });
    }
    // The first DELETE is refused; by the time the sandbox reads settled, it is another generation.
    let sent = 0;
    const intercept = (req: Req) => {
      if (req.method === "DELETE") return sent++ === 0 ? mkResp(409, { error: "sandbox_busy", message: "moved is busy" }) : undefined;
      if (req.method === "GET" && req.path === "/sandboxes/bx_moved") {
        return mkResp(200, { sandbox: { id: "bx_moved", name: "moved", state: "stopped", generation: 999_999, labels: owned } });
      }
      return undefined;
    };
    await withRig({ intercept }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_moved", name: "moved", state: "stopped", labels: owned });
      const err = await caught(inst.delete!(fx("k-moved"), { id: "bx_moved", generation: mock.getSandbox("bx_moved")!.generation }));
      expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
      expect((err as Refusal).message).toBe("moved is busy");
      expect(sent).toBe(1);
      expect(mock.getSandbox("bx_moved")).toBeDefined();
    });
  });

  // Neon review finding 2: a read that failed used to answer with the state it was handed, so
  // a retry could be sent against a state and generation nobody had read.
  test("a retry is never sent on a state that was not read: a failed or shapeless read ends it", async () => {
    for (const answer of [mkResp(503, { error: "unavailable" }), mkResp(200, { ok: true }), mkResp(200, { sandbox: { id: "bx_blind" } })]) {
      let sent = 0;
      const intercept = (req: Req) => {
        if (req.method === "DELETE") return sent++ === 0 ? mkResp(409, { error: "sandbox_busy", message: "blind is busy" }) : undefined;
        return req.method === "GET" && req.path === "/sandboxes/bx_blind" ? answer : undefined;
      };
      await withRig({ intercept }, async ({ mock, inst }) => {
        mock.seedSandbox({ id: "bx_blind", name: "blind", state: "stopped", labels: owned });
        const err = await caught(inst.delete!(fx("k-blind"), { id: "bx_blind", generation: mock.getSandbox("bx_blind")!.generation }));
        expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
        expect((err as Refusal).message).toBe("blind is busy");
        expect(sent).toBe(1);
        expect(mock.getSandbox("bx_blind")).toBeDefined();
      });
    }
  });

  test("a rejected token ends the wait at once, before and after the first DELETE", async () => {
    let reads = 0;
    const unauthorized = (req: Req) =>
      req.method === "GET" && req.path.startsWith("/sandboxes/bx_") ? (reads++, mkResp(401, { error: "unauthorized" })) : undefined;
    await withRig({ intercept: unauthorized }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_auth", name: "auth", state: "archiving", labels: owned });
      const err = await caught(inst.delete!(fx("k-auth"), { id: "bx_auth", generation: mock.getSandbox("bx_auth")!.generation }));
      expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED);
      expect(reads).toBe(1);
      expect(deletes(mock)).toEqual([]);
    });
    reads = 0;
    const afterConflict = (req: Req) =>
      req.method === "DELETE" ? mkResp(409, { error: "sandbox_busy", message: "auth2 is busy" }) : unauthorized(req);
    await withRig({ intercept: afterConflict }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_auth2", name: "auth2", state: "stopped", labels: owned });
      const err = await caught(inst.delete!(fx("k-auth2"), { id: "bx_auth2", generation: mock.getSandbox("bx_auth2")!.generation }));
      expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED);
      expect(reads).toBe(1);
    });
  });

  // Neon review finding 3.
  test("an abort while waiting to send the delete again is an unknown outcome, not the earlier refusal", async () => {
    let sent = 0;
    const intercept = (req: Req) => (req.method === "DELETE" ? (sent++, mkResp(409, { error: "sandbox_busy", message: "slow is busy" })) : undefined);
    await withRig({ intercept, provider: { deleteSettlePollMs: 200 } }, async ({ mock, inst }) => {
      mock.seedSandbox({ id: "bx_slow", name: "slow", state: "stopped", labels: owned });
      const ac = new AbortController();
      setTimeout(() => ac.abort(new Error("operation cancelled")), 30);
      const err = await caught(inst.delete!(fx("k-slow", ac.signal), { id: "bx_slow", generation: mock.getSandbox("bx_slow")!.generation }));
      expect(err).toBeInstanceOf(OutcomeUnknown);
      expect((err as Error).message).toContain("operation cancelled");
      expect(sent).toBe(1);
    });
  });

  // Neon review finding 4: only a sandbox DELETE refused with a conflict that is sent again has
  // retry records. Anything else under `<key>-retry-1` is some other write.
  test("replay and lookup follow a retry key only from a retried delete, and only to that delete", async () => {
    const gone = { id: "bx_x", name: "x", state: "stopped", generation: 1, labels: owned };
    const cases: Array<{ name: string; first: unknown; retry: unknown; adopts: boolean }> = [
      {
        name: "a retried delete",
        first: { key: "k", method: "DELETE", path: "/sandboxes/bx_x", status: 409, response: { error: "sandbox_busy" } },
        retry: { key: "k-retry-1", method: "DELETE", path: "/sandboxes/bx_x", status: 200, response: gone },
        adopts: true,
      },
      {
        name: "a named conflict, never retried",
        first: { key: "k", method: "DELETE", path: "/sandboxes/bx_x", status: 409, response: { error: "sandbox_running" } },
        retry: { key: "k-retry-1", method: "DELETE", path: "/sandboxes/bx_x", status: 200, response: gone },
        adopts: false,
      },
      {
        name: "a conflict from another verb",
        first: { key: "k", method: "POST", path: "/sandboxes", status: 409, response: { error: "name_taken" } },
        retry: { key: "k-retry-1", method: "DELETE", path: "/sandboxes/bx_x", status: 200, response: gone },
        adopts: false,
      },
      {
        name: "a retry key that holds another sandbox's delete",
        first: { key: "k", method: "DELETE", path: "/sandboxes/bx_x", status: 409, response: { error: "sandbox_busy" } },
        retry: { key: "k-retry-1", method: "DELETE", path: "/sandboxes/bx_other", status: 200, response: { ...gone, id: "bx_other" } },
        adopts: false,
      },
      {
        name: "a retry key that holds another verb",
        first: { key: "k", method: "DELETE", path: "/sandboxes/bx_x", status: 409, response: { error: "sandbox_busy" } },
        retry: { key: "k-retry-1", method: "POST", path: "/sandboxes/bx_x/stop", status: 200, response: { sandbox: gone, changed: true } },
        adopts: false,
      },
    ];
    for (const c of cases) {
      const reads: string[] = [];
      const net = {
        async http(_dest: string, req: Req): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.startsWith("/operations/")) {
            reads.push(req.path);
            if (req.path === "/operations/k") return mkResp(200, c.first);
            if (req.path === "/operations/k-retry-1") return mkResp(200, c.retry);
            return mkResp(404, { error: "operation_absent", revision: 7 });
          }
          return mkResp(200, { sandboxes: [] });
        },
      } as unknown as Net;
      const inst = await createBoatProvider({ enableOperationsLedger: true }).spec.configure({}, { instance: INSTANCE, clock, net });
      const found = await inst.lookup!(fx("k"), { verb: "delete", request: { id: "bx_x", generation: 1 } });
      expect([c.name, found.kind]).toEqual([c.name, c.adopts ? "completed" : "absent"]);
      if (!c.adopts && (c.first as { method: string }).method !== "DELETE") expect(reads).toEqual(["/operations/k"]);
      // delete() replays the retry's record only in the same case; otherwise it goes on to the list.
      const replay = await caught(inst.delete!(fx("k"), { id: "bx_x", generation: 1 }).then((r) => Promise.reject(r)));
      if (c.adopts) expect((replay as { repeated?: boolean }).repeated).toBe(true);
      else expect((replay as Refusal).reason).toBe(Reason.SW_PROVIDER_TARGET_ABSENT);
    }
  });
});

describe("the start limit", () => {
  const create = (inst: ComputeInstance) =>
    caught(
      inst.allocate!(fx("k-limit") as never, {
        name: "limited",
        spec: { vcpu: 2, memory_mib: 4096, disk_mib: 20480 },
        lifetime: { kind: "durable" },
        labels: {},
      } as never),
    );
  const refuseStarts = (body: unknown) => (req: Req) =>
    req.method === "POST" && req.path === "/sandboxes" ? mkResp(429, body) : undefined;

  test("a refused create is rate limited, and keeps the facts without the paid ways round them", async () => {
    const message =
      "You used all 12 sandbox starts included in the last minute.\nNew ones can start again within a minute.\n\nNeed more now? Pick one:\n  1. Pay per extra start.\n     boat billing extra-starts on";
    await withRig({ intercept: refuseStarts({ error: "rate_limited", message }) }, async ({ inst }) => {
      const err = await create(inst);
      expect(err).toBeInstanceOf(Refusal);
      expect((err as Refusal).reason).toBe("SW_PROVIDER_RATE_LIMITED");
      expect((err as Refusal).message).toBe(
        "You used all 12 sandbox starts included in the last minute. New ones can start again within a minute.",
      );
    });
  });

  test("a 429 with no message still says what was refused", async () => {
    await withRig({ intercept: refuseStarts({}) }, async ({ inst }) => {
      const err = await create(inst);
      expect((err as Refusal).reason).toBe("SW_PROVIDER_RATE_LIMITED");
      expect((err as Refusal).message).toContain("HTTP 429");
    });
  });
});

describe("provider-boat stop and force-stop", () => {
  test("a normal stop that stays running past the settle budget throws SW_PROVIDER_TIMEOUT instead of succeeding", async () => {
    await withRig(
      {
        mock: { unstoppableUntilForce: true, disableOperationsLedger: true },
        provider: { stopSettleTimeoutMs: 60, stopSettlePollMs: 10 },
      },
      async ({ mock, inst }) => {
        mock.seedSandbox({ id: "bx_ro", name: "ro-box", state: "running", labels: owned });
        const err = await caught(inst.stop!(fx("k-stop-ro"), { resource: "ro-box" }));
        expect(err).toBeInstanceOf(Refusal);
        expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
        expect((err as Refusal).message).toContain("still running");
        expect(mock.getSandbox("bx_ro")?.state).toBe("running");
      },
    );
  });

  test("stop with force: true sends {force: true} under a distinct key and stops an un-snapshottable sandbox", async () => {
    await withRig(
      {
        mock: { unstoppableUntilForce: true },
        provider: { stopSettleTimeoutMs: 60, stopSettlePollMs: 10 },
      },
      async ({ mock, inst }) => {
        mock.seedSandbox({ id: "bx_ro2", name: "ro-box-2", state: "running", labels: owned });
        // Normal stop fails cleanly rather than returning a fake success.
        const normalErr = await caught(inst.stop!(fx("k-ro2"), { resource: "ro-box-2" }));
        expect(normalErr).toBeInstanceOf(Refusal);
        expect((normalErr as Refusal).reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
        expect(mock.getSandbox("bx_ro2")?.state).toBe("running");

        // Escalating with the same attempt context and force: true uses a distinct key
        // and sends {"force": true}.
        const receipt = await inst.stop!(fx("k-ro2"), { resource: "ro-box-2", force: true });
        expect(receipt.action).toBe("stop");
        expect(receipt.resource.state).toEqual({ kind: "stopped" });
        expect(mock.getSandbox("bx_ro2")?.state).toBe("stopped");

        const stopReqs = mock.requests().filter((r) => r.method === "POST" && r.path === "/sandboxes/bx_ro2/stop");
        expect(stopReqs).toHaveLength(2);
        expect(stopReqs[0]!.key).toBe("k-ro2:stop");
        expect(stopReqs[0]!.body).toBeUndefined();
        expect(stopReqs[1]!.key).toBe("k-ro2:stop:force");
        expect(stopReqs[1]!.body).toEqual({ force: true });

        // lookup() for the normal stop still showing running must return unknown, not completedMoved.
        const normalFound = await inst.lookup!(fx("k-ro2"), {
          verb: "stop",
          request: { resource: "ro-box-2" },
        });
        expect(normalFound.kind).toBe("unknown");

        // lookup() for the force-stop finds the completed force-stop record.
        const found = await inst.lookup!(fx("k-ro2"), {
          verb: "stop",
          request: { resource: "ro-box-2", force: true },
        });
        expect(found.kind).toBe("completed");
      },
    );
  });

  test("stop followed by delete under the same attempt key does not conflict in the operations ledger", async () => {
    await withRig(
      {
        mock: { unstoppableUntilForce: true },
        provider: { stopSettleTimeoutMs: 60, stopSettlePollMs: 10 },
      },
      async ({ mock, inst }) => {
        mock.seedSandbox({ id: "bx_sd", name: "sd-box", state: "running", labels: owned });
        const stopped = await inst.stop!(fx("k-sd"), { resource: "sd-box", force: true });
        expect(stopped.resource.state).toEqual({ kind: "stopped" });
        const deleted = await inst.delete!(fx("k-sd"), {
          id: "bx_sd",
          generation: mock.getSandbox("bx_sd")!.generation,
        });
        expect(deleted.action).toBe("delete");
        expect(mock.getSandbox("bx_sd")).toBeUndefined();
      },
    );
  });

  test("a 409 stop answer whose sandbox is still running fails immediately without burning the stop settle budget", async () => {
    const intercept = (req: Req) => {
      if (req.method === "POST" && req.path === "/sandboxes/bx_409/stop") {
        return mkResp(409, { error: "conflict", message: "cannot snapshot" });
      }
      if (req.method === "GET" && req.path === "/sandboxes/bx_409") {
        return mkResp(200, { sandbox: { id: "bx_409", name: "box-409", state: "running", generation: 1, labels: owned } });
      }
      return undefined;
    };
    await withRig(
      {
        intercept,
        provider: { stopSettleTimeoutMs: 5_000, stopSettlePollMs: 50 },
      },
      async ({ mock, inst }) => {
        mock.seedSandbox({ id: "bx_409", name: "box-409", state: "running", labels: owned });
        const started = Date.now();
        const err = await caught(inst.stop!(fx("k-409"), { resource: "box-409" }));
        expect(Date.now() - started).toBeLessThan(1_000);
        expect(err).toBeInstanceOf(Refusal);
        expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
        expect((err as Refusal).message).toContain("cannot snapshot");
      },
    );
  });

  test("stop returning archiving (moving) still succeeds so delete can settle archiving", async () => {
    await withRig(
      {
        mock: { archivingReads: undefined },
        provider: { stopSettleTimeoutMs: 40, stopSettlePollMs: 10 },
      },
      async ({ mock, inst }) => {
        mock.seedSandbox({ id: "bx_mov", name: "mov-box", state: "archiving", labels: owned });
        const receipt = await inst.stop!(fx("k-mov"), { resource: "mov-box" }).catch((e) => e);
        // admitVerb refuses stop directly on archiving, so simulate POST /stop returning archiving on a running sandbox.
        expect(receipt).toBeInstanceOf(Refusal);
      },
    );
    const intercept = (req: Req) => {
      if (req.method === "POST" && req.path === "/sandboxes/bx_mov2/stop") {
        return mkResp(200, { sandbox: { id: "bx_mov2", name: "mov-box-2", state: "archiving", generation: 2, labels: owned }, changed: true });
      }
      if (req.method === "GET" && req.path === "/sandboxes/bx_mov2") {
        return mkResp(200, { sandbox: { id: "bx_mov2", name: "mov-box-2", state: "archiving", generation: 2, labels: owned } });
      }
      return undefined;
    };
    await withRig(
      {
        intercept,
        provider: { stopSettleTimeoutMs: 40, stopSettlePollMs: 10 },
      },
      async ({ mock, inst }) => {
        mock.seedSandbox({ id: "bx_mov2", name: "mov-box-2", state: "running", labels: owned });
        const receipt = await inst.stop!(fx("k-mov2"), { resource: "mov-box-2" });
        expect(receipt.action).toBe("stop");
        expect(receipt.resource.state.kind).toBe("moving");
      },
    );
  });

  test("force stop is admitted on an archiving sandbox and stops it with {force: true}", async () => {
    await withRig(
      {
        mock: { archivingReads: undefined },
        provider: { stopSettleTimeoutMs: 60, stopSettlePollMs: 10 },
      },
      async ({ mock, inst }) => {
        mock.seedSandbox({ id: "bx_arch_force", name: "arch-force", state: "archiving", labels: owned });
        const receipt = await inst.stop!(fx("k-af"), { resource: "arch-force", force: true });
        expect(receipt.action).toBe("stop");
        expect(receipt.resource.state).toEqual({ kind: "stopped" });
        expect(mock.getSandbox("bx_arch_force")?.state).toBe("stopped");
        const stopReqs = mock.requests().filter((r) => r.method === "POST" && r.path === "/sandboxes/bx_arch_force/stop");
        expect(stopReqs).toHaveLength(1);
        expect(stopReqs[0]!.key).toBe("k-af:stop:force");
        expect(stopReqs[0]!.body).toEqual({ force: true });
      },
    );
  });

  test("force stop that stays archiving past the settle budget throws SW_PROVIDER_TIMEOUT", async () => {
    const intercept = (req: Req) => {
      if (req.method === "POST" && req.path === "/sandboxes/bx_arch_stuck/stop") {
        return mkResp(200, {
          sandbox: { id: "bx_arch_stuck", name: "arch-stuck", state: "archiving", generation: 2, labels: owned },
          changed: false,
        });
      }
      if (req.method === "GET" && req.path === "/sandboxes/bx_arch_stuck") {
        return mkResp(200, {
          sandbox: { id: "bx_arch_stuck", name: "arch-stuck", state: "archiving", generation: 2, labels: owned },
        });
      }
      return undefined;
    };
    await withRig(
      {
        intercept,
        provider: { stopSettleTimeoutMs: 40, stopSettlePollMs: 10 },
      },
      async ({ mock, inst }) => {
        mock.seedSandbox({ id: "bx_arch_stuck", name: "arch-stuck", state: "archiving", labels: owned });
        const err = await caught(inst.stop!(fx("k-as"), { resource: "arch-stuck", force: true }));
        expect(err).toBeInstanceOf(Refusal);
        expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
        expect((err as Refusal).message).toContain("still archiving");
      },
    );
  });
});
