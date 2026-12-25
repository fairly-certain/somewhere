import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import * as sdk from "../../../../sdk/ts/provider-sdk/src/index.ts";
import type { HttpResponse, Net } from "../../../../sdk/ts/provider-sdk/src/index.ts";
import * as boat from "../src/provider.ts";

function mkResp(status: number, body: unknown): HttpResponse {
  const text = JSON.stringify(body);
  return {
    status,
    headers: [],
    body: new TextEncoder().encode(text),
    text: () => text,
    json: <T = unknown>() => body as T,
    header: () => undefined,
  };
}

const clock = { now: () => new Date("2026-12-05T00:00:00Z"), isManual: () => false };

type Req = { method: string; path: string; headers?: Record<string, string>; json?: { command?: string }; timeoutMs?: number };

describe("provider-boat uses the shared provider-sdk exec hardening primitives", () => {
  test("re-exported primitives are the SDK's own objects, not copies", () => {
    expect(boat.AsyncSemaphore).toBe(sdk.AsyncSemaphore);
    expect(boat.SW_PROVIDER_RATE_LIMITED).toBe(sdk.SW_PROVIDER_RATE_LIMITED);
    expect(boat.DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL).toBe(sdk.DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL);
    expect(boat.DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX).toBe(sdk.DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX);
    expect(boat.DEFAULT_EXEC_SEMAPHORE_WAIT_MS).toBe(sdk.DEFAULT_EXEC_SEMAPHORE_WAIT_MS);
    expect(boat.DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS).toBe(sdk.DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS);
    expect(boat.DEFAULT_GUEST_EXEC_READY_POLL_MS).toBe(sdk.DEFAULT_GUEST_EXEC_READY_POLL_MS);
    expect(boat.DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS).toBe(sdk.DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS);
  });

  test("staged stdin run keeps the <key>-stdin-prep / -stdin-<n> / -stdin-cat idempotency keys", async () => {
    const stdin = new Uint8Array(2 * boat.STAGE_STDIN_CHUNK_BYTES + 10).fill(0x61);
    const digest = createHash("sha256").update(stdin).digest("hex");
    const keys: string[] = [];
    let runCommand = "";

    const fakeNet = {
      async http(_dest: string, req: Req): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mkResp(200, { sandboxes: [{ id: "bx_dd", name: "m1", state: "running", labels: { "sw.instance": "boat" } }] });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_dd/commands") {
          const key = req.headers?.["Idempotency-Key"] ?? "";
          keys.push(key);
          if (key.endsWith("-stdin-cat")) {
            return mkResp(200, { exitCode: 0, stdout: `BYTES=${stdin.byteLength}\nSHA=${digest}\n`, stderr: "" });
          }
          if (key === "k-dd") runCommand = req.json?.command ?? "";
          return mkResp(200, { exitCode: 0, stdout: "", stderr: "" });
        }
        return mkResp(404, { error: "not_found" });
      },
    } as unknown as Net;

    const app = boat.createBoatProvider({ commandStdin: false });
    const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
    const ran = await inst.run!(
      { attempt: { operation: "op-dd", restart: 0, fence: 1 }, key: "k-dd", daemon: {}, capability: "exec", signal: new AbortController().signal },
      { machine: "m1", argv: ["cat"], dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S", stdin },
      { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
    );

    expect(ran).toEqual({ kind: "exited", status: 0 });
    expect(keys[0]).toBe("k-dd-stdin-prep");
    expect(keys.slice(1, 4).sort()).toEqual(["k-dd-stdin-0", "k-dd-stdin-1", "k-dd-stdin-2"]);
    expect(keys.slice(4)).toEqual(["k-dd-stdin-cat", "k-dd"]);
    // The run wrapper re-checks the digest under boat's diagnostic label.
    expect(runCommand).toContain(`'${digest}'`);
    expect(runCommand).toContain("forge-boat: staged stdin checksum mismatch");
  });

  test("readiness probe keeps the <key>-exec-ready-<n> idempotency keys and bounds its HTTP timeout", async () => {
    const probeKeys: string[] = [];
    const probeHttpTimeouts: Array<number | undefined> = [];
    let probes = 0;

    const fakeNet = {
      async http(_dest: string, req: Req): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) return mkResp(404, { error: "not_found" });
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mkResp(200, {
            sandboxes: [{ id: "bx_rd", name: "m-rd", state: "stopped", generation: 1, labels: { "sw.instance": "boat" } }],
          });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_rd/resume") {
          return mkResp(200, { sandbox: { id: "bx_rd", name: "m-rd", state: "running", generation: 2 }, changed: true });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_rd/commands") {
          probes++;
          probeKeys.push(req.headers?.["Idempotency-Key"] ?? "");
          probeHttpTimeouts.push(req.timeoutMs);
          return mkResp(200, { exitCode: probes === 1 ? 1 : 0, stdout: "", stderr: probes === 1 ? "warming" : "" });
        }
        return mkResp(404, { error: "not_found" });
      },
    } as unknown as Net;

    const app = boat.createBoatProvider({ guestExecReadyTimeoutMs: 2_000, guestExecReadyPollMs: 10, guestExecProbeTimeoutSeconds: 2 });
    const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
    const started = await inst.start(
      { attempt: { operation: "op-rd", restart: 0, fence: 1 }, key: "k-rd", daemon: {}, capability: "machine.start.v1", signal: new AbortController().signal },
      { resource: "m-rd", generation: 1 },
    );

    expect(started.resource.state).toEqual({ kind: "running" });
    expect(probeKeys).toEqual(["k-rd-exec-ready-0", "k-rd-exec-ready-1"]);
    // The probe's bounded HTTP timeout reaches the wire instead of the 30s exec default.
    for (const t of probeHttpTimeouts) {
      expect(t).toBeDefined();
      expect(t!).toBeLessThanOrEqual(4_000);
    }
  });
});
