/**
 * A command's input goes in the `stdin` field of the request that runs it, where a 700 KB input
 * once cost seventeen more.
 */
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  Reason,
  SW_META_INSTANCE,
  SW_PROVIDER_RATE_LIMITED,
  type Attempted,
  type ComputeInstance,
  type HttpResponse,
  type LookupContext,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { COMMAND_STDIN_CHUNK_BYTES, createBoatProvider } from "../src/provider.ts";
import { startMockBoat, type RunningMockBoat } from "./mock-boat.ts";

const INSTANCE = "boat-stdin";
const clock = { now: () => new Date("2026-12-25T00:00:00Z"), isManual: () => false };
const labels = { [SW_META_INSTANCE]: INSTANCE };

interface Sent {
  method: string;
  path: string;
  json?: { command?: string; stdin?: string };
}

interface Rig {
  mock: RunningMockBoat;
  inst: ComputeInstance;
  sent: Sent[];
}

const listingsOf = (sent: Sent[]) => sent.filter((r) => r.method === "GET" && r.path.startsWith("/sandboxes?"));
const commandsOf = (sent: Sent[]) => sent.filter((r) => r.path.endsWith("/commands"));

/** Boat over a socket to the mock; `rewrite` edits a request on its way. */
async function withRig(rewrite: (req: Sent) => Sent, body: (rig: Rig) => Promise<void>): Promise<void> {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "boat-stdin-")));
  const mock = await startMockBoat(dir, 0);
  try {
    const sent: Sent[] = [];
    const net = {
      async http(_dest: string, req: Sent & { headers?: Record<string, string> }): Promise<HttpResponse> {
        sent.push(req);
        const out = rewrite(req);
        const resp = await fetch(`${mock.baseUrl}${out.path}`, {
          method: req.method,
          headers: { Authorization: `Bearer ${mock.token}`, "Content-Type": "application/json", ...(req.headers ?? {}) },
          body: out.json !== undefined ? JSON.stringify(out.json) : undefined,
          tls: { rejectUnauthorized: false },
        } as RequestInit);
        const text = await resp.text();
        return {
          status: resp.status,
          headers: [],
          body: new TextEncoder().encode(text),
          text: () => text,
          json: <T>() => JSON.parse(text) as T,
          header: (name: string) => resp.headers.get(name) ?? undefined,
        };
      },
    } as unknown as Net;
    const app = createBoatProvider({ base: mock.baseUrl, deleteSettlePollMs: 5 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net });
    await body({ mock, inst, sent });
  } finally {
    await mock.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

async function run(inst: ComputeInstance, key: string, machine: string, argv: string[], stdin?: Uint8Array) {
  const out: Buffer[] = [];
  const err: Buffer[] = [];
  const ran = await inst.run!(
    { attempt: { operation: `op-${key}`, restart: 0, fence: 1 }, key, daemon: {}, capability: "exec", signal: new AbortController().signal },
    { machine, argv, dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S", ...(stdin ? { stdin } : {}) },
    { stdout: async (c) => void out.push(Buffer.from(c)), stderr: async (c) => void err.push(Buffer.from(c)), truncated: () => {} },
  );
  return { ran, stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8") };
}

const sha = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const binary = (size: number) => new Uint8Array(size).map((_, i) => (i * 31 + (i >> 8)) % 256);
const same = (req: Sent) => req;

describe("provider-boat command stdin", () => {
  test("large text and binary input each travel in the one request that runs the command", async () => {
    await withRig(same, async ({ mock, inst, sent }) => {
      mock.seedSandbox({ name: "m", state: "running", labels });
      const text = Buffer.from("line of text\n".repeat(60_000));
      const bytes = binary(700_001);

      const first = await run(inst, "k-text", "m", ["sha256sum"], text);
      expect(first).toMatchObject({ ran: { kind: "exited", status: 0 }, stdout: `${sha(text)}  -\n` });
      // The first input of a process also asks, once, whether boat.dev delivers `stdin`.
      expect(commandsOf(sent)).toHaveLength(2);
      expect(commandsOf(sent)[1]!.json!.stdin).toBe(text.toString());

      sent.length = 0;
      const second = await run(inst, "k-bytes", "m", ["sha256sum"], bytes);
      expect(second.stdout).toBe(`${sha(bytes)}  -\n`);
      expect(commandsOf(sent)).toHaveLength(1);
      const file = commandsOf(sent)[0]!.json!.command!.match(/\/tmp\/forge-stdin-[0-9a-f]{16}/)![0];
      expect(existsSync(file)).toBe(false);
    });
  });

  test("input over one request's limit is staged in megabyte chunks", async () => {
    await withRig(same, async ({ mock, inst, sent }) => {
      mock.seedSandbox({ name: "m", state: "running", labels });
      const bytes = binary(COMMAND_STDIN_CHUNK_BYTES * 2 + 5);
      const res = await run(inst, "k-huge", "m", ["sha256sum"], bytes);
      expect(res.stdout).toBe(`${sha(bytes)}  -\n`);
      // probe, prepare, three chunks, assemble and verify, run
      expect(commandsOf(sent)).toHaveLength(7);
    });
  });

  test("where stdin is not delivered, the probe finds out and the input goes inside commands", async () => {
    const drop = (req: Sent): Sent => (req.json?.stdin === undefined ? req : { ...req, json: { command: req.json.command } });
    await withRig(drop, async ({ mock, inst, sent }) => {
      mock.seedSandbox({ name: "m", state: "running", labels });
      const bytes = binary(100_000);
      expect((await run(inst, "k-old", "m", ["sha256sum"], bytes)).stdout).toBe(`${sha(bytes)}  -\n`);
      expect((await run(inst, "k-old-2", "m", ["sha256sum"], bytes)).stdout).toBe(`${sha(bytes)}  -\n`);
      expect(sent.filter((r) => r.json?.stdin !== undefined)).toHaveLength(1);
    });
  });

  test("input changed on the way is refused by the guest before the command starts", async () => {
    const flip = (req: Sent): Sent =>
      req.json?.stdin !== undefined && req.json.stdin.length > 1000 ? { ...req, json: { ...req.json, stdin: `X${req.json.stdin.slice(1)}` } } : req;
    await withRig(flip, async ({ mock, inst }) => {
      mock.seedSandbox({ name: "m", state: "running", labels });
      const res = await run(inst, "k-flip", "m", ["sh", "-c", "echo ran"], Buffer.from("a".repeat(100_000)));
      expect(res.ran).toEqual({ kind: "exited", status: 125 });
      expect(res.stdout).toBe("");
      expect(res.stderr).toContain("staged stdin checksum mismatch");
    });
  });

  test("takesCommandStdin propagates 404 on a stale cached sandbox instead of firing duplicate probes", async () => {
    const lose = (req: Sent): Sent => (req.path.endsWith("/commands") ? { ...req, path: "/sandboxes/bx_none/commands" } : req);
    let losing = false;
    await withRig((req) => (losing ? lose(req) : req), async ({ mock, inst, sent }) => {
      mock.seedSandbox({ id: "bx_here", name: "m", state: "running", labels });
      // Prime `recent` with a stdin-less run so `commandStdin` is still unprobed.
      await run(inst, "k-prime", "m", ["sh", "-c", "exit 0"]);
      losing = true;
      sent.length = 0;
      await expect(run(inst, "k-stale-stdin", "m", ["cat"], binary(100_000))).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_TARGET_ABSENT,
      });
      expect(listingsOf(sent)).toHaveLength(1);
      expect(commandsOf(sent)).toHaveLength(1);
    });
  });

  test("takesCommandStdin propagates 429 instead of swallowing it into a second probe or chunk fallback", async () => {
    const sent: Sent[] = [];
    const net = {
      async http(_dest: string, req: Sent): Promise<HttpResponse> {
        sent.push(req);
        const status = req.path.endsWith("/commands") ? 429 : 200;
        const body = req.path.endsWith("/commands")
          ? { message: "slow down" }
          : { sandboxes: [{ id: "bx_1", name: "m", state: "running", labels }] };
        const text = JSON.stringify(body);
        return {
          status,
          headers: [],
          body: new TextEncoder().encode(text),
          text: () => text,
          json: <T>() => JSON.parse(text) as T,
          header: () => undefined,
        };
      },
    } as unknown as Net;
    const inst = await createBoatProvider().spec.configure({}, { instance: INSTANCE, clock, net });
    await expect(run(inst, "k-429-probe", "m", ["cat"], binary(100_000))).rejects.toMatchObject({
      reason: SW_PROVIDER_RATE_LIMITED,
    });
    expect(commandsOf(sent)).toHaveLength(1);
  });

  test("HTTP 413 error message reports command and stdin bytes when stdin is present", async () => {
    const net = {
      async http(_dest: string, req: Sent): Promise<HttpResponse> {
        const status = req.path.endsWith("/commands") ? 413 : 200;
        const body = req.path.endsWith("/commands")
          ? { message: "payload too large" }
          : { sandboxes: [{ id: "bx_1", name: "m", state: "running", labels }] };
        const text = JSON.stringify(body);
        return {
          status,
          headers: [],
          body: new TextEncoder().encode(text),
          text: () => text,
          json: <T>() => JSON.parse(text) as T,
          header: () => undefined,
        };
      },
    } as unknown as Net;
    const inst = await createBoatProvider({ commandStdin: true }).spec.configure({}, { instance: INSTANCE, clock, net });
    await expect(run(inst, "k-413-stdin", "m", ["cat"], Buffer.from("a".repeat(100_000)))).rejects.toThrow(
      /command \+ 100000-byte stdin/,
    );
  });
});

describe("provider-boat file transfer", () => {
  test("a 5 MB file goes up and comes back in chunks of 2 MiB, one command each", async () => {
    await withRig(same, async ({ mock, inst, sent }) => {
      mock.seedSandbox({ name: "m", state: "running", labels });
      const cx = (key: string) => ({ attempt: { operation: `op-${key}`, restart: 0, fence: 1 }, key, daemon: {}, capability: "test", signal: new AbortController().signal });
      const ft = inst.fileTransfer!;
      expect(ft.capabilities().max_parallel).toBe(4);
      const chunk = ft.capabilities().max_request_bytes;
      expect(chunk).toBe(2 * 1024 * 1024);
      const file = binary(5_000_000);
      const dir = realpathSync(mkdtempSync(join(tmpdir(), "boat-ft-")));
      const path = join(dir, "file.bin");
      try {
        for (let offset = 0; offset < file.length; offset += chunk) {
          const data = file.subarray(offset, offset + chunk);
          expect(await ft.stageWriteRange(cx(`up-${offset}`), { machine: "m", stage_id: "s1", path, offset, data })).toMatchObject({
            kind: "ok",
            value: { bytes_written: data.length, chunk_sha256: sha(data) },
          });
        }
        await ft.commitStagedFile(cx("commit"), { machine: "m", stage_id: "s1", path, expected_size: file.length, expected_sha256: sha(file), mode: 0o600 });
        // The probe, three chunks and the commit.
        expect(commandsOf(sent)).toHaveLength(5);
        const back: Buffer[] = [];
        for (let offset = 0, eof = false; !eof; ) {
          const got = await ft.downloadRange(cx(`down-${offset}`), { machine: "m", path, offset, length: chunk });
          if (got.kind !== "ok") throw new Error(got.kind);
          back.push(Buffer.from(got.value.data));
          offset += got.value.data.length;
          eof = got.value.eof;
        }
        expect(sha(Buffer.concat(back))).toBe(sha(file));
        expect(commandsOf(sent)).toHaveLength(8);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  });
});

describe("provider-boat commands at once", () => {
  /** The most commands boat.dev holds at once when 100 are asked for over `machines` sandboxes. */
  async function mostAtOnce(machines: number): Promise<number> {
    let [now, most] = [0, 0];
    const release: Array<() => void> = [];
    const sandboxes = Array.from({ length: machines }, (_, i) => ({ id: `bx_${i}`, name: `m${i}`, state: "running", labels }));
    const net = {
      async http(_dest: string, req: Sent): Promise<HttpResponse> {
        let body: unknown = { sandboxes };
        if (req.path.endsWith("/commands")) {
          most = Math.max(most, ++now);
          await new Promise<void>((resolve) => release.push(resolve));
          now--;
          body = { exitCode: 0, stdout: "", stderr: "" };
        }
        const text = JSON.stringify(body);
        return {
          status: 200,
          headers: [],
          body: new TextEncoder().encode(text),
          text: () => text,
          json: <T>() => JSON.parse(text) as T,
          header: () => undefined,
        };
      },
    } as unknown as Net;
    const inst = await createBoatProvider().spec.configure({}, { instance: INSTANCE, clock, net });
    let left = 100;
    const runs = Array.from({ length: left }, (_, i) =>
      run(inst, `k-${i}`, `m${i % machines}`, ["true"]).finally(() => left--),
    );
    while (left > 0) {
      // Every command that can start has, once a turn of the event loop adds none.
      for (let seen = -1; seen !== release.length; ) {
        seen = release.length;
        await new Promise((resolve) => setTimeout(resolve, 0));
      }
      release.splice(0).forEach((done) => done());
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    await Promise.all(runs);
    return most;
  }

  test("an instance runs 64, and one sandbox 8", async () => {
    expect(await mostAtOnce(100)).toBe(64);
    expect(await mostAtOnce(1)).toBe(8);
  });
});

describe("provider-boat run target", () => {
  test("a run seconds after a listing sends the command and nothing else", async () => {
    await withRig(same, async ({ mock, inst, sent }) => {
      mock.seedSandbox({ name: "m", state: "running", labels });
      await run(inst, "k-1", "m", ["sh", "-c", "exit 0"]);
      await run(inst, "k-2", "m", ["sh", "-c", "exit 0"]);
      expect(listingsOf(sent)).toHaveLength(1);
      expect(commandsOf(sent)).toHaveLength(2);
    });
  });

  test("a machine stopped, deleted and made again under one name is run on the new sandbox", async () => {
    await withRig(same, async ({ mock, inst, sent }) => {
      const cx = (key: string) => ({ attempt: { operation: `op-${key}`, restart: 0, fence: 1 }, key, daemon: {}, capability: "test", instance: INSTANCE, clock, signal: new AbortController().signal });
      mock.seedSandbox({ id: "bx_old", name: "m", state: "running", labels });
      await run(inst, "k-1", "m", ["sh", "-c", "exit 0"]);
      await inst.stop!(cx("k-stop"), { resource: "m" });
      const stopped = (await inst.list(cx("k-list"), { names: ["m"] })).resources[0]!;
      await inst.delete!(cx("k-del"), { id: stopped.id, generation: stopped.generation });
      mock.seedSandbox({ id: "bx_new", name: "m", state: "running", labels });
      sent.length = 0;
      await run(inst, "k-2", "m", ["sh", "-c", "exit 0"]);
      expect(commandsOf(sent).map((r) => r.path)).toEqual(["/sandboxes/bx_new/commands"]);
    });
  });

  for (const [what, stdin] of [
    ["", undefined],
    [" with staged input", binary(COMMAND_STDIN_CHUNK_BYTES + 1)],
  ] as const) {
    test(`a sandbox replaced behind the listing's back is listed once more, and the command${what} runs once`, async () => {
      await withRig(same, async ({ mock, inst, sent }) => {
        const outside = { Authorization: `Bearer ${mock.token}`, "Idempotency-Key": "k-outside" };
        const tls = { rejectUnauthorized: false };
        mock.seedSandbox({ id: "bx_old", name: "m", state: "running", labels });
        await run(inst, "k-1", "m", ["sh", "-c", "exit 0"]);
        await fetch(`${mock.baseUrl}/sandboxes/bx_old/stop`, { method: "POST", headers: outside, tls } as RequestInit);
        const gone = await fetch(`${mock.baseUrl}/sandboxes/bx_old`, {
          method: "DELETE",
          headers: { ...outside, "Idempotency-Key": "k-outside-del", "X-Ascii-Confirm-Delete": "bx_old" },
          tls,
        } as RequestInit);
        expect(gone.status).toBe(200);
        mock.seedSandbox({ id: "bx_new", name: "m", state: "running", labels });
        sent.length = 0;
        const res = await run(inst, "k-2", "m", ["sh", "-c", "cat >/dev/null; echo ran"], stdin);
        expect(res).toMatchObject({ ran: { kind: "exited", status: 0 }, stdout: "ran\n" });
        expect(listingsOf(sent)).toHaveLength(1);
        // After an unknown outcome, the lookup finds the send that ran.
        const attempted = { verb: "run", request: { machine: "m" } } as unknown as Attempted;
        const lookup = { key: "k-2", signal: new AbortController().signal } as unknown as LookupContext;
        expect(await inst.lookup!(lookup, attempted)).toMatchObject({ kind: "completed" });
      });
    });
  }

  test("a sandbox that is gone and not replaced is refused after one more listing", async () => {
    const lose = (req: Sent): Sent => (req.path.endsWith("/commands") ? { ...req, path: "/sandboxes/bx_none/commands" } : req);
    let losing = false;
    await withRig((req) => (losing ? lose(req) : req), async ({ mock, inst, sent }) => {
      mock.seedSandbox({ id: "bx_here", name: "m", state: "running", labels });
      await run(inst, "k-1", "m", ["sh", "-c", "exit 0"]);
      losing = true;
      sent.length = 0;
      await expect(run(inst, "k-2", "m", ["sh", "-c", "exit 0"])).rejects.toMatchObject({ reason: "SW_PROVIDER_TARGET_ABSENT" });
      expect(listingsOf(sent)).toHaveLength(1);
      expect(commandsOf(sent)).toHaveLength(1);
    });
  });

  test("a sandbox stopped behind the listing's back runs nothing, and the next run lists again", async () => {
    await withRig(same, async ({ mock, inst, sent }) => {
      mock.seedSandbox({ id: "bx_gone", name: "m", state: "running", labels });
      await run(inst, "k-1", "m", ["sh", "-c", "exit 0"]);
      await fetch(`${mock.baseUrl}/sandboxes/bx_gone/stop`, {
        method: "POST",
        headers: { Authorization: `Bearer ${mock.token}`, "Idempotency-Key": "k-outside" },
        tls: { rejectUnauthorized: false },
      } as RequestInit);
      sent.length = 0;
      expect((await run(inst, "k-2", "m", ["sh", "-c", "exit 0"])).ran.kind).toBe("not_running");
      expect(listingsOf(sent)).toHaveLength(0);
      expect((await run(inst, "k-3", "m", ["sh", "-c", "exit 0"])).ran.kind).toBe("not_running");
      expect(listingsOf(sent)).toHaveLength(1);
    });
  });
});
