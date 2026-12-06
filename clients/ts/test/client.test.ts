import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as Chunk from "effect/Chunk";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Stream from "effect/Stream";
import {
  BundleProtocol2Transport,
  canonicalDigest,
  ContiguousCursorTracker,
  CONTRACT_VERSION,
  cursorsEqual,
  defaultDaemonSocket,
  SW_API_HEADER,
  SW_CONTEXT_HEADER,
  SomewhereClient,
  SomewhereClientError,
  SwdError,
  formatCursor,
  fullJitterBackoffMs,
  parseCursor,
  parseOperationIdTimestampMs,
  parseSseChunk,
  selectPriceTier,
  sleepAbortable,
  SuspendablePool,
  UnixSocketTransport,
  type SomewhereOperation,
  type SomewhereStreamEvent,
  type StreamConnectionStatus,
} from "../src/index.ts";

function startTestUnixServer(
  dir: string,
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<{ socketPath: string; close: () => Promise<void> }> {
  const socketPath = join(dir, "swd-test.sock");
  const server = http.createServer(handler);
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => {
      resolve({
        socketPath,
        close: () =>
          new Promise<void>((resClose) => {
            server.close(() => resClose());
          }),
      });
    });
  });
}

describe("@somewhere/client cursors & environment resolution", () => {
  test("parseCursor and formatCursor round-trip monotonic authority:epoch:seq", () => {
    const raw = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:3:4188";
    const parsed = parseCursor(raw);
    expect(parsed).toEqual({
      authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
      epoch: 3,
      seq: 4188,
      raw,
    });
    expect(formatCursor(parsed!.authority, parsed!.epoch, parsed!.seq)).toBe(raw);
    expect(cursorsEqual(raw, parsed)).toBe(true);
    expect(cursorsEqual(raw, "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:3:4189")).toBe(false);
    expect(parseCursor("bad")).toBeUndefined();
    expect(parseCursor("dmn_1:x:2")).toBeUndefined();
    expect(parseCursor("dmn_1:2:3:4")).toBeUndefined();
  });

  test("defaultDaemonSocket honors SOMEWHERE_SOCKET and falls back to ~/.local/state/somewhere/sw-api.sock", () => {
    const prevSw = process.env.SOMEWHERE_SOCKET;
    try {
      process.env.SOMEWHERE_SOCKET = "/tmp/somewhere.sock";
      expect(defaultDaemonSocket()).toBe("/tmp/somewhere.sock");

      delete process.env.SOMEWHERE_SOCKET;
      expect(defaultDaemonSocket().endsWith("/.local/state/somewhere/sw-api.sock")).toBe(true);
    } finally {
      if (prevSw === undefined) delete process.env.SOMEWHERE_SOCKET;
      else process.env.SOMEWHERE_SOCKET = prevSw;
    }
  });
});

describe("@somewhere/client Context-aware dual transport (Unix socket + Bundle Protocol 2)", () => {
  test("UnixSocketTransport sends X-Sw-Context and context field only when non-default", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-client-ctx-"));
    const recorded: Array<{ url: string; ctxHeader?: string; body?: Record<string, unknown> }> = [];
    const srv = await startTestUnixServer(dir, (req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const rawBody = Buffer.concat(chunks).toString("utf8");
        recorded.push({
          url: req.url ?? "",
          ctxHeader: req.headers[SW_CONTEXT_HEADER.toLowerCase()] as string | undefined,
          body: rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : undefined,
        });
        expect(req.headers[SW_API_HEADER.toLowerCase()]).toBe("1");

        const path = (req.url ?? "").split("?", 1)[0];
        if (path === "/v1/daemon") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ arguments: { daemon: "dmn_ctx_1" } }));
          return;
        }
        if (path === "/v1/views/registry") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              cursor: "dmn_ctx_1:1:10",
              rows: [
                { capability: "kernel.operation.answer.v1", schema_in: "sha256:abc" },
                { capability: "vpn.profile.connect.v1", schema_in: "sha256:def" },
              ],
            }),
          );
          return;
        }
        if (path === "/v1/views/vpn") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              cursor: "dmn_ctx_1:1:11",
              rows: [
                {
                  current: {
                    kind: "profile:backup",
                    profile: { id: "backup", default: false },
                  },
                },
                {
                  current: {
                    kind: "profile:work",
                    profile: { id: "work", default: true },
                  },
                },
              ],
            }),
          );
          return;
        }
        if (path === "/v1/views/conditions") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              cursor: "dmn_ctx_1:1:11",
              rows: [
                {
                  current: {
                    subject: "machine/m1",
                    type: "reach.v1",
                    status: "true",
                    generation: 2,
                    remaining_repair_budget: 3,
                    permitted_next_actions: ["vpn.profile.connect.v1"],
                  },
                },
              ],
            }),
          );
          return;
        }
        if (path === "/v1/views/decisions") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              cursor: "dmn_ctx_1:1:11",
              rows: [{ id: "dec_1", operation: "op_wait_1", ask: "confirm-deploy", state: "open" }],
            }),
          );
          return;
        }
        if (path === "/v1/views/evidence") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              cursor: "dmn_ctx_1:1:12",
              rows: [
                { offset: 5, text: "world" },
                { offset: 0, text: "hello " },
              ],
            }),
          );
          return;
        }
        if (path === "/v1/intents") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              id: "op_ans_1",
              state: "succeeded",
              capability: "kernel.operation.answer.v1",
              result: { answered: true },
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end("{}");
      });
    });

    try {
      const defaultClient = new SomewhereClient({ socketPath: srv.socketPath });
      expect(await defaultClient.authority()).toBe("dmn_ctx_1");
      expect(recorded[0]?.ctxHeader).toBeUndefined();

      const ctxClient = new SomewhereClient({ socketPath: srv.socketPath, context: "acme" });
      const { conditions, cursor } = await ctxClient.readConditions({ subject: "machine/m1" });
      expect(cursor).toBe("dmn_ctx_1:1:11");
      expect(conditions[0]?.type).toBe("reach.v1");
      expect(conditions[0]?.permitted_next_actions).toEqual(["vpn.profile.connect.v1"]);

      const { decisions } = await ctxClient.listDecisions({ operation: "op_wait_1" });
      expect(decisions[0]?.id).toBe("dec_1");

      const ev = await ctxClient.readEvidence("ev_123", "/stdout");
      expect(ev.text).toBe("hello world");
      expect(ev.cursor).toBe("dmn_ctx_1:1:12");

      const op = await ctxClient.answerOperation("op_wait_1", { approved: true }, { ask: "confirm-deploy" });
      expect(op.state).toBe("succeeded");

      await ctxClient.vpnOn("work");
      const vpnReq = recorded.find(
        (r) =>
          r.url === "/v1/intents?hydrate_max_bytes=4194304" &&
          r.body?.capability === "vpn.profile.connect.v1",
      );
      expect(vpnReq?.body?.arguments).toEqual({ id: "work" });

      await ctxClient.vpnOn("");
      const vpnReqs = recorded.filter(
        (r) =>
          r.url === "/v1/intents?hydrate_max_bytes=4194304" &&
          r.body?.capability === "vpn.profile.connect.v1",
      );
      expect(vpnReqs.length).toBe(2);
      expect(vpnReqs[1]?.body?.arguments).toEqual({ id: "work" });

      const intentReq = recorded.find((r) => r.url === "/v1/intents?hydrate_max_bytes=4194304");
      expect(intentReq?.ctxHeader).toBe("acme");
      expect(intentReq?.body?.context).toBe("acme");
      expect(intentReq?.body?.contract_version).toBe(CONTRACT_VERSION);

      const condReq = recorded.find((r) => r.url.startsWith("/v1/views/conditions"));
      expect(condReq?.ctxHeader).toBe("acme");
      expect(condReq?.url).toContain("context=acme");
    } finally {
      await srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("BundleProtocol2Transport routes host.view / host.invoke / host.events without opening sockets", async () => {
    const rpcCalls: Array<{ method: string; params: Record<string, unknown> }> = [];
    const client = new SomewhereClient({
      context: "work-ctx",
      bundleRpc: async (method, params) => {
        rpcCalls.push({ method, params });
        if (method === "host.view" && params.view === "registry") {
          return {
            cursor: "dmn_bundle_1:2:50",
            rows: [{ capability: "machine.start.v1", schema_in: "sha256:start" }],
          };
        }
        if (method === "host.view" && params.view === "conditions") {
          return {
            cursor: "dmn_bundle_1:2:50",
            rows: [{ subject: "vpn/corp", type: "reach.v1", status: "true" }],
          };
        }
        if (method === "host.invoke") {
          return {
            id: "op_bundle_1",
            state: "succeeded",
            capability: params.capability,
            result: { machine: "m1", state: "running" },
          };
        }
        if (method === "host.events") {
          return {
            status: 200,
            frames: [
              { id: "dmn_bundle_1:2:51", event: "operation.settled", data: { op: "op_bundle_1" } },
            ],
          };
        }
        return {};
      },
    });

    expect(client.transport).toBeInstanceOf(BundleProtocol2Transport);
    const { conditions } = await client.readConditions();
    expect(conditions[0]?.subject).toBe("vpn/corp");

    const op = await client.submitIntent("machine.start.v1", { machine: "m1" });
    expect(op.id).toBe("op_bundle_1");

    const events = await Effect.runPromise(
      Stream.runCollect(client.eventsStream({ after: "dmn_bundle_1:2:50", stopOnEof: true })),
    );
    expect(events.length).toBe(1);
    expect(events[0]?.kind).toBe("entry");
    expect(events[0]?.cursor).toBe("dmn_bundle_1:2:51");

    expect(rpcCalls.some((c) => c.method === "host.view" && c.params.view === "daemon")).toBe(false);
    expect(rpcCalls.some((c) => c.method === "host.view" && c.params.context === "work-ctx")).toBe(true);
    expect(rpcCalls.some((c) => c.method === "host.invoke" && c.params.context === "work-ctx")).toBe(true);
    expect(rpcCalls.some((c) => c.method === "host.events" && c.params.context === "work-ctx")).toBe(true);
  });
});

describe("@somewhere/client Law 5: tear-free Cursor-aligned multi-View reads", () => {
  test("retries skewed concurrent View reads until all Views share exact (authority, epoch, seq)", async () => {
    let callNum = 0;
    const client = new SomewhereClient({
      bundleRpc: async (_method, params) => {
        callNum += 1;
        // First attempt: machines at seq 41, conditions at seq 42 (torn!).
        if (callNum === 1) {
          return { cursor: "dmn_1:1:41", rows: [{ machine: "a", state: "stopped" }] };
        }
        if (callNum === 2) {
          return { cursor: "dmn_1:1:42", rows: [{ subject: "a", status: "true" }] };
        }
        // Second attempt: both aligned at seq 42!
        if (params.view === "machines") {
          return { cursor: "dmn_1:1:42", rows: [{ machine: "a", state: "running" }] };
        }
        return { cursor: "dmn_1:1:42", rows: [{ subject: "a", status: "true" }] };
      },
    });

    const aligned = await client.readAlignedViews([{ name: "machines" }, { name: "conditions" }]);
    expect(aligned.cursor).toBe("dmn_1:1:42");
    expect(aligned.attempts).toBe(2);
    expect(aligned.views.machines?.rows[0]?.state).toBe("running");
    expect(aligned.views.conditions?.rows[0]?.status).toBe("true");
  });

  test("refuses to return torn cross-seq Views when skew persists past maxAttempts", async () => {
    let seq = 100;
    const client = new SomewhereClient({
      bundleRpc: async () => ({
        cursor: `dmn_1:1:${++seq}`,
        rows: [],
      }),
    });

    await expect(
      client.readAlignedViews([{ name: "machines" }, { name: "conditions" }], { maxAttempts: 3 }),
    ).rejects.toMatchObject({ code: "SW_VIEW_CURSOR_SKEW" });
  });

  test("multi-page view() retries SW_VIEW_CURSOR_SKEW from page 0 when cursor is unpinned, and throws when pinned or exhausted", async () => {
    // 1. Concurrent commit lands between page 1 and page 2 on attempt 1 -> attempt 2 restarts from page 0 and succeeds.
    const seenOffsets: Array<number | undefined> = [];
    let attempt1PageCalls = 0;
    const client = new SomewhereClient({
      bundleRpc: async (_method, params) => {
        expect("cursor" in params).toBe(false);
        const offsetParam = typeof params.offset === "number" ? params.offset : undefined;
        seenOffsets.push(offsetParam);
        attempt1PageCalls += 1;
        // Attempt 1, page 1: cursor seq 10 with continuation token
        if (attempt1PageCalls === 1) {
          return {
            cursor: "dmn_1:1:10",
            rows: [{ id: "old-1" }],
            omissions: { continuation: "dmn_1:1:10+1" },
          };
        }
        // Attempt 1, page 2: commit landed -> cursor moved to seq 11 -> skew!
        if (attempt1PageCalls === 2) {
          return {
            cursor: "dmn_1:1:11",
            rows: [{ id: "old-2" }],
          };
        }
        // Attempt 2, page 1 (restarted from offset 0 with no continuation cursor): seq 11
        if (attempt1PageCalls === 3) {
          return {
            cursor: "dmn_1:1:11",
            rows: [{ id: "new-1" }],
            omissions: { continuation: "dmn_1:1:11+1" },
          };
        }
        // Attempt 2, page 2: consistent seq 11
        return {
          cursor: "dmn_1:1:11",
          rows: [{ id: "new-2" }],
        };
      },
    });

    const rows = await client.view<{ id: string }>("machines");
    expect(rows).toEqual([{ id: "new-1" }, { id: "new-2" }]);
    expect(seenOffsets).toEqual([undefined, 1, undefined, 1]);

    // 2. When the caller explicitly pins a cursor, SW_VIEW_CURSOR_SKEW propagates immediately with 0 retries.
    let pinnedCalls = 0;
    const pinnedClient = new SomewhereClient({
      bundleRpc: async () => {
        pinnedCalls += 1;
        if (pinnedCalls === 1) {
          return {
            cursor: "dmn_1:1:20",
            rows: [{ id: "p1" }],
            omissions: { continuation: "tok-2" },
          };
        }
        return {
          cursor: "dmn_1:1:21",
          rows: [{ id: "p2" }],
        };
      },
    });
    await expect(
      pinnedClient.view("machines", undefined, { cursor: "dmn_1:1:20" }),
    ).rejects.toMatchObject({ code: "SW_VIEW_CURSOR_SKEW" });
    expect(pinnedCalls).toBe(2); // Single attempt (page 1 + skewed page 2), no retry.

    // 3. When skew persists across all 3 default attempts, view() propagates SW_VIEW_CURSOR_SKEW.
    let skewCalls = 0;
    const alwaysSkewClient = new SomewhereClient({
      bundleRpc: async () => {
        skewCalls += 1;
        const isPage1 = skewCalls % 2 === 1;
        return {
          cursor: `dmn_1:1:${100 + skewCalls}`,
          rows: [{ id: `r-${skewCalls}` }],
          omissions: isPage1 ? { continuation: `next-${skewCalls}` } : undefined,
        };
      },
    });
    await expect(alwaysSkewClient.view("machines")).rejects.toMatchObject({
      code: "SW_VIEW_CURSOR_SKEW",
    });
    expect(skewCalls).toBe(6); // 3 attempts x 2 pages each.
  });
});

describe("@somewhere/client Law 7: ContiguousCursorTracker & cancel-safe Effect.Stream", () => {
  test("never advances watermark past min(open_seqs) - 1 on out-of-order completions or mid-window failures", async () => {
    const tracker = new ContiguousCursorTracker("dmn_1:4:10");
    const persisted: Array<{ cursor: string; seq: number }> = [];
    const persist = async (cursor: string, seq: number) => {
      persisted.push({ cursor, seq });
    };

    // Events 11, 12, 13 open inside debounced/grouped windows.
    tracker.open(11, "dmn_1:4:11");
    tracker.open(12, "dmn_1:4:12");
    tracker.open(13, "dmn_1:4:13");

    // seq 12 and 13 finish BEFORE seq 11! Watermark MUST stay at 10 (min(open) - 1).
    tracker.complete(12);
    tracker.complete(13);
    expect(tracker.checkpointWatermark().seq).toBe(10);
    expect(tracker.checkpointWatermark().cursor).toBe("dmn_1:4:10");
    expect(tracker.checkpointWatermark().minOpenSeq).toBe(11);
    expect((await tracker.commitCheckpoint(persist)).persisted).toBe(false);
    expect(persisted).toHaveLength(0);

    // If seq 11 fails mid-window, watermark MUST remain pinned at 10.
    tracker.fail(11);
    expect(tracker.checkpointWatermark().seq).toBe(10);
    expect((await tracker.commitCheckpoint(persist)).persisted).toBe(false);

    // Once seq 11 retries and commits, watermark jumps contiguously straight to 13 and clears pending map!
    tracker.complete(11);
    expect(tracker.checkpointWatermark().seq).toBe(13);
    expect(tracker.checkpointWatermark().cursor).toBe("dmn_1:4:13");
    expect(tracker.pendingCount).toBe(0);
    const res = await tracker.commitCheckpoint(persist);
    expect(res).toEqual({ persisted: true, seq: 13, cursor: "dmn_1:4:13" });
    expect(persisted).toEqual([{ cursor: "dmn_1:4:13", seq: 13 }]);

    // Epoch change requires explicit reset() from resnapshot.
    expect(() => tracker.open(1, "dmn_1:5:1")).toThrow(SomewhereClientError);
    tracker.reset("dmn_1:5:20");
    expect(tracker.checkpointWatermark().cursor).toBe("dmn_1:5:20");
    expect(tracker.pendingCount).toBe(0);
  });

  test("advances watermark cleanly across sparse context/view-filtered sequences without leaking pending state", async () => {
    const tracker = new ContiguousCursorTracker("dmn_sparse:2:10");
    const persisted: Array<{ cursor: string; seq: number }> = [];
    const persist = async (cursor: string, seq: number) => {
      persisted.push({ cursor, seq });
    };

    // Context-filtered SSE delivers sparse global sequences [12, 15, 20] (gaps at 11, 13, 14, 16-19).
    tracker.open(12, "dmn_sparse:2:12");
    tracker.open(15, "dmn_sparse:2:15");
    tracker.open(20, "dmn_sparse:2:20");
    expect(tracker.pendingCount).toBe(3);

    // Completing 15 and 20 while 12 is still open MUST keep watermark pinned at 10.
    tracker.complete(15);
    tracker.complete(20);
    expect(tracker.checkpointWatermark()).toEqual({
      seq: 10,
      cursor: "dmn_sparse:2:10",
      minOpenSeq: 12,
      openCount: 1,
      failedCount: 0,
    });
    expect((await tracker.commitCheckpoint(persist)).persisted).toBe(false);

    // Once 12 completes, watermark jumps straight to 20 and all completed entries are pruned.
    tracker.complete(12);
    expect(tracker.checkpointWatermark()).toEqual({
      seq: 20,
      cursor: "dmn_sparse:2:20",
      minOpenSeq: undefined,
      openCount: 0,
      failedCount: 0,
    });
    expect(tracker.pendingCount).toBe(0);
    expect(await tracker.commitCheckpoint(persist)).toEqual({
      persisted: true,
      seq: 20,
      cursor: "dmn_sparse:2:20",
    });
    expect(persisted).toEqual([{ cursor: "dmn_sparse:2:20", seq: 20 }]);

    // Monotonic guard ignores older/duplicate sequences <= watermark.
    tracker.open(15);
    tracker.complete(20);
    expect(tracker.pendingCount).toBe(0);
    expect(tracker.checkpointWatermark().seq).toBe(20);
  });

  test("sparse failed sequence pins watermark below failure even when later sparse sequences complete", () => {
    const tracker = new ContiguousCursorTracker("dmn_sparse:2:10");
    tracker.open(12, "dmn_sparse:2:12");
    tracker.open(15, "dmn_sparse:2:15");
    tracker.open(18, "dmn_sparse:2:18");

    tracker.fail(12);
    tracker.complete(15);
    tracker.complete(18);

    // Watermark MUST stay at 10 and never skip failed seq 12.
    expect(tracker.checkpointWatermark()).toEqual({
      seq: 10,
      cursor: "dmn_sparse:2:10",
      minOpenSeq: 12,
      openCount: 0,
      failedCount: 1,
    });
    expect(tracker.pendingCount).toBe(3);

    // Completing 12 unblocks the entire prefix through 18 and empties pending state.
    tracker.complete(12);
    expect(tracker.checkpointWatermark().seq).toBe(18);
    expect(tracker.pendingCount).toBe(0);
  });

  test("fullJitterBackoffMs stays bounded in [0, min(max, base * 2^attempt)]", () => {
    expect(fullJitterBackoffMs(0, { baseDelayMs: 100, maxDelayMs: 1000, rng: () => 0.5 })).toBe(50);
    expect(fullJitterBackoffMs(3, { baseDelayMs: 100, maxDelayMs: 1000, rng: () => 0.99 })).toBe(792);
    expect(fullJitterBackoffMs(10, { baseDelayMs: 100, maxDelayMs: 1000, rng: () => 1 })).toBe(1000);
  });

  test("parseSseChunk decodes keepalives, entries, and resnapshot frames across chunk boundaries", () => {
    const p1 = parseSseChunk("", ": keepalive\n\nid: dmn_1:1:5\nevent: entry\ndata: {\"a\":");
    expect(p1.frames).toHaveLength(0);
    const p2 = parseSseChunk(p1.rest, "1}\n\nid: dmn_1:1:9\nevent: resnapshot\ndata: {\"cursor\":\"dmn_1:1:9\",\"view\":\"fleet\"}\n\n");
    expect(p2.frames).toHaveLength(2);
    expect(p2.frames[0]?.id).toBe("dmn_1:1:5");
    expect(p2.frames[0]?.data).toBe('{"a":1}');
    expect(p2.frames[1]?.event).toBe("resnapshot");
  });

  test("Effect.Stream handles HTTP 410 Follow::Behind resnapshot, reconnects with cursor, and cancels cleanly", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-client-sse-"));
    const seenUrls: string[] = [];
    let closedConnections = 0;

    const srv = await startTestUnixServer(dir, (req, res) => {
      const url = req.url ?? "";
      seenUrls.push(url);
      const attempt = seenUrls.length;

      if (attempt === 1) {
        // Simulate Follow::Behind HTTP 410 with resnapshot cursor.
        res.writeHead(410, { "content-type": "application/json" });
        res.end(JSON.stringify({ cursor: "dmn_sse:2:20", view: "fleet", budget: { bytes: 16384 } }));
        return;
      }

      if (attempt === 2) {
        // Send one entry then drop connection to exercise full-jitter reconnect.
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(`id: dmn_sse:2:21\nevent: op.done\ndata: {"seq":21}\n\n`);
        res.end();
        return;
      }

      // Third connection streams an entry and stays open until client fiber cancels.
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(`id: dmn_sse:2:22\nevent: op.done\ndata: {"seq":22}\n\n`);
      let counted = false;
      const markClosed = () => {
        if (!counted) {
          counted = true;
          closedConnections += 1;
        }
      };
      req.on("close", markClosed);
      res.on("close", markClosed);
    });

    try {
      const client = new SomewhereClient({ socketPath: srv.socketPath });
      const resnapshots: SomewhereStreamEvent[] = [];
      const stream = client.eventsStream({
        after: "dmn_sse:1:5",
        backoff: { baseDelayMs: 5, maxDelayMs: 20, rng: () => 0.1 },
        onResnapshot: (ev) => {
          resnapshots.push(ev);
        },
      });

      const received = await Effect.runPromise(
        Stream.runCollect(Stream.take(stream, 3)),
      );
      expect(received).toHaveLength(3);
      expect(received[0]?.kind).toBe("resnapshot");
      expect(received[0]?.cursor).toBe("dmn_sse:2:20");
      expect(received[1]?.kind).toBe("entry");
      expect(received[1]?.cursor).toBe("dmn_sse:2:21");
      expect(received[2]?.kind).toBe("entry");
      expect(received[2]?.cursor).toBe("dmn_sse:2:22");
      expect(resnapshots).toHaveLength(1);
      expect(seenUrls[0]).toContain("after=dmn_sse%3A1%3A5");
      expect(seenUrls[1]).toContain("after=dmn_sse%3A2%3A20");
      expect(seenUrls[2]).toContain("after=dmn_sse%3A2%3A21");

      // Also test abrupt fiber interruption aborts open stream without hanging.
      const fiber = Effect.runFork(
        Stream.runDrain(
          client.eventsStream({
            after: "dmn_sse:2:22",
            backoff: { baseDelayMs: 5, maxDelayMs: 20, rng: () => 0.1 },
          }),
        ),
      );
      await sleepAbortable(30);
      await Effect.runPromise(Fiber.interrupt(fiber));
      await sleepAbortable(30);
      expect(closedConnections).toBeGreaterThanOrEqual(1);
    } finally {
      await srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("@somewhere/client Law 4: priority-boosted Slot.suspend() pool", () => {
  test("parent suspending on child never deadlocks a 1-slot pool and resumes ahead of queued roots", async () => {
    const pool = new SuspendablePool(1);
    const trace: string[] = [];

    let releaseChild!: () => void;
    const childGate = new Promise<void>((resolve) => {
      releaseChild = resolve;
    });

    const parentPromise = pool.run(async (slot) => {
      trace.push("parent:start");
      expect(slot.isHoldingPermit).toBe(true);

      const childVal = await slot.suspend(async () => {
        expect(slot.isHoldingPermit).toBe(false);
        expect(pool.suspendedCount).toBe(1);
        return await pool.run(
          async () => {
            trace.push("child:start");
            await childGate;
            trace.push("child:end");
            return 42;
          },
          { priority: "child" },
        );
      });

      expect(slot.isHoldingPermit).toBe(true);
      trace.push(`parent:resumed:${childVal}`);
      return childVal;
    });

    // Queue a new root arrival while parent is suspended and child is running.
    await sleepAbortable(10);
    const secondRootPromise = pool.run(async () => {
      trace.push("root2:start");
      return "root2";
    });
    await sleepAbortable(10);
    expect(pool.queuedRootCount).toBe(1);

    // Let child finish; resuming parent MUST run before root2!
    releaseChild();
    const [parentRes, root2Res] = await Promise.all([parentPromise, secondRootPromise]);

    expect(parentRes).toBe(42);
    expect(root2Res).toBe("root2");
    expect(trace).toEqual([
      "parent:start",
      "child:start",
      "child:end",
      "parent:resumed:42",
      "root2:start",
    ]);
    expect(pool.activeCount).toBe(0);
    expect(pool.suspendedCount).toBe(0);
  });

  test("runEffect + suspendEffect works cleanly in Effect fibers without leaking permits", async () => {
    const pool = new SuspendablePool(1);
    const result = await Effect.runPromise(
      pool.runEffect((slot) =>
        Effect.gen(function* () {
          const child = yield* slot.suspendEffect(
            pool.runEffect(() => Effect.succeed("child-ok"), { priority: "child" }),
          );
          return `parent-${child}`;
        }),
      ),
    );
    expect(result).toBe("parent-child-ok");
    expect(pool.activeCount).toBe(0);
    expect(pool.suspendedCount).toBe(0);
  });
});

describe("SwdError export alias", () => {
  test("exports SwdError as an alias of SomewhereClientError", () => {
    const err = new SwdError("SW_DAEMON_UNAVAILABLE", "daemon offline", {
      status: 503,
      hint: "start swd",
    });
    expect(SwdError).toBe(SomewhereClientError);
    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(SomewhereClientError);
    expect(err).toBeInstanceOf(SwdError);
    expect(err.code).toBe("SW_DAEMON_UNAVAILABLE");
    expect(err.status).toBe(503);
    expect(err.hint).toBe("start swd");
  });
});

describe("@somewhere/client perceived latency, coyote time, and graceful degradation", () => {
  test("submitIntent ramps polling with capped exponential backoff and invokes onProgress", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-client-poll-"));
    const pollTimestamps: number[] = [];
    let pollCount = 0;

    const srv = await startTestUnixServer(dir, (req, res) => {
      const path = (req.url ?? "").split("?", 1)[0];
      res.writeHead(200, { "content-type": "application/json" });
      if (path === "/v1/daemon") {
        res.end(JSON.stringify({ arguments: { daemon: "dmn_poll_1" } }));
        return;
      }
      if (path === "/v1/views/registry") {
        res.end(
          JSON.stringify({
            cursor: "dmn_poll_1:1:1",
            rows: [{ capability: "machine.start.v1", schema_in: "sha256:start" }],
          }),
        );
        return;
      }
      if (path === "/v1/intents") {
        res.end(
          JSON.stringify({
            id: "op_poll_1",
            state: "accepted",
            capability: "machine.start.v1",
          }),
        );
        return;
      }
      if (path === "/v1/operations/op_poll_1") {
        pollTimestamps.push(Date.now());
        pollCount += 1;
        const state = pollCount < 4 ? "running" : "succeeded";
        res.end(
          JSON.stringify({
            id: "op_poll_1",
            state,
            capability: "machine.start.v1",
            result: state === "succeeded" ? { state: "running" } : undefined,
          }),
        );
        return;
      }
      res.end("{}");
    });

    try {
      const client = new SomewhereClient({ socketPath: srv.socketPath });
      const seenStates: string[] = [];
      const op = await client.submitIntent(
        "machine.start.v1",
        { machine: "m1" },
        {
          pollMs: 15,
          maxPollMs: 60,
          onProgress: (progressOp: SomewhereOperation) => {
            seenStates.push(progressOp.state);
          },
        },
      );
      expect(op.state).toBe("succeeded");
      expect(seenStates).toEqual(["accepted", "running", "running", "running", "succeeded"]);
      expect(pollTimestamps).toHaveLength(4);
      // Backoff ramps 15ms -> 30ms -> 60ms -> 60ms, so later gaps exceed early gaps.
      const gap1 = pollTimestamps[1]! - pollTimestamps[0]!;
      const gap3 = pollTimestamps[3]! - pollTimestamps[2]!;
      expect(gap3).toBeGreaterThanOrEqual(gap1);
    } finally {
      await srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("submitIntent honors AbortSignal immediately during poll sleep", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-client-abort-"));
    let getCalls = 0;

    const srv = await startTestUnixServer(dir, (req, res) => {
      const path = (req.url ?? "").split("?", 1)[0];
      res.writeHead(200, { "content-type": "application/json" });
      if (path === "/v1/daemon") {
        res.end(JSON.stringify({ arguments: { daemon: "dmn_abort_1" } }));
        return;
      }
      if (path === "/v1/views/registry") {
        res.end(
          JSON.stringify({
            cursor: "dmn_abort_1:1:1",
            rows: [{ capability: "machine.start.v1", schema_in: "sha256:start" }],
          }),
        );
        return;
      }
      if (path === "/v1/intents") {
        res.end(
          JSON.stringify({
            id: "op_abort_1",
            state: "running",
            capability: "machine.start.v1",
          }),
        );
        return;
      }
      if (path === "/v1/operations/op_abort_1") {
        getCalls += 1;
        res.end(JSON.stringify({ id: "op_abort_1", state: "running", capability: "machine.start.v1" }));
        return;
      }
      res.end("{}");
    });

    try {
      const client = new SomewhereClient({ socketPath: srv.socketPath });
      const ac = new AbortController();
      const start = Date.now();
      const timer = setTimeout(() => ac.abort(), 30);
      try {
        await expect(
          client.submitIntent(
            "machine.start.v1",
            { machine: "m1" },
            { pollMs: 5_000, maxPollMs: 5_000, signal: ac.signal },
          ),
        ).rejects.toMatchObject({ code: "SW_REQUEST_ABORTED" });
      } finally {
        clearTimeout(timer);
      }
      const elapsed = Date.now() - start;
      expect(elapsed).toBeLessThan(500);
      expect(getCalls).toBe(0);

      // Direct check on portable sleepAbortable helper.
      const sleepAc = new AbortController();
      const sStart = Date.now();
      setTimeout(() => sleepAc.abort(), 10);
      await sleepAbortable(5_000, sleepAc.signal);
      expect(Date.now() - sStart).toBeLessThan(500);
    } finally {
      await srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("subscribeEvents emits connected, reconnecting, and disconnected coyote-time status transitions", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-client-status-"));
    let attempt = 0;

    const srv = await startTestUnixServer(dir, (_req, res) => {
      attempt += 1;
      if (attempt === 1) {
        // Connect, deliver one event, then drop EOF so client enters reconnecting.
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(`id: dmn_s:1:1\nevent: entry\ndata: {"n":1}\n\n`);
        res.end();
        return;
      }
      if (attempt === 2) {
        // Transient 503 during reconnect.
        res.writeHead(503, { "content-type": "text/plain" });
        res.end("restarting");
        return;
      }
      // Recover on third attempt and stay open until Stream.take(2) closes the stream.
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(`id: dmn_s:1:2\nevent: entry\ndata: {"n":2}\n\n`);
    });

    try {
      const client = new SomewhereClient({ socketPath: srv.socketPath });
      const statuses: StreamConnectionStatus[] = [];
      const stream = client.eventsStream({
        backoff: { baseDelayMs: 5, maxDelayMs: 10, rng: () => 0.5 },
        onStatus: (st) => statuses.push(st),
      });

      const received = await Effect.runPromise(Stream.runCollect(Stream.take(stream, 2)));
      expect(received).toHaveLength(2);
      expect(statuses.map((s) => s.state)).toEqual([
        "connected",
        "reconnecting",
        "reconnecting",
        "connected",
        "disconnected",
      ]);
      expect(statuses[1]?.attempt).toBe(1);
      expect(statuses[2]?.attempt).toBe(2);
      expect(statuses[2]?.error).toBeInstanceOf(SomewhereClientError);

      // Exhausting maxReconnects emits disconnected with the terminal error.
      const failStatuses: StreamConnectionStatus[] = [];
      const offlineClient = new SomewhereClient({ socketPath: join(dir, "missing.sock") });
      await expect(
        Effect.runPromise(
          Stream.runCollect(
            offlineClient.eventsStream({
              maxReconnects: 1,
              backoff: { baseDelayMs: 5, maxDelayMs: 5, rng: () => 0.5 },
              onStatus: (st) => failStatuses.push(st),
            }),
          ),
        ),
      ).rejects.toThrow();
      expect(failStatuses.map((s) => s.state)).toEqual(["reconnecting", "disconnected"]);
      expect(failStatuses[0]?.attempt).toBe(1);
      expect(failStatuses[1]?.error).toBeDefined();
    } finally {
      await srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("estimateJournalSpend surfaces degraded + warnings on partial View failure instead of silent $0.00", async () => {
    const now = new Date("2026-12-02T12:00:00Z");

    // 1. Healthy views omit degraded and warnings for backwards compatibility.
    const healthyClient = new SomewhereClient({
      bundleRpc: async (_method, params) => {
        if (params.view === "providers") {
          return {
            cursor: "dmn_1:1:1",
            rows: [{ instance: "boat", kind: "boat", cost: { per_hour: 0.5, currency: "USD" } }],
          };
        }
        if (params.view === "operations") {
          return {
            cursor: "dmn_1:1:1",
            rows: [
              {
                state: "succeeded",
                capability: "machine.start.v1",
                settled_at: "2026-12-02T10:00:00Z",
                arguments: { machine: "boat/dev", instance: "boat" },
              },
            ],
          };
        }
        return { rows: [] };
      },
    });
    const healthy = await healthyClient.estimateJournalSpend(now);
    expect(healthy.totalEstimatedUsd).toBe(1);
    expect(healthy.entries).toHaveLength(1);
    expect(healthy.degraded).toBeUndefined();
    expect(healthy.warnings).toBeUndefined();

    // 2. Partial failure (providers View fails while operations succeeds) flags degraded + warning.
    const partialClient = new SomewhereClient({
      bundleRpc: async (_method, params) => {
        if (params.view === "providers") {
          throw new SomewhereClientError("SW_DAEMON_UNAVAILABLE", "providers view offline");
        }
        if (params.view === "operations") {
          return {
            cursor: "dmn_1:1:1",
            rows: [
              {
                state: "succeeded",
                capability: "machine.start.v1",
                settled_at: "2026-12-02T10:00:00Z",
                arguments: { machine: "boat/dev", instance: "boat" },
              },
            ],
          };
        }
        return { rows: [] };
      },
    });
    const partial = await partialClient.estimateJournalSpend(now);
    expect(partial.totalEstimatedUsd).toBe(0);
    expect(partial.entries).toHaveLength(1);
    expect(partial.degraded).toBe(true);
    expect(partial.warnings).toHaveLength(1);
    expect(partial.warnings?.[0]).toContain("providers view unavailable");

    // 3. Both views fail -> degraded + two warnings so callers distinguish error from zero spend.
    const downClient = new SomewhereClient({
      bundleRpc: async () => {
        throw new SomewhereClientError("SW_DAEMON_UNAVAILABLE", "swd unreachable");
      },
    });
    const down = await downClient.estimateJournalSpend(now);
    expect(down.totalEstimatedUsd).toBe(0);
    expect(down.entries).toHaveLength(0);
    expect(down.degraded).toBe(true);
    expect(down.warnings).toHaveLength(2);
    expect(down.warnings?.some((w) => w.includes("providers view unavailable"))).toBe(true);
    expect(down.warnings?.some((w) => w.includes("operations view unavailable"))).toBe(true);
  });

  test("estimateJournalSpend accurately parses real swd operations rows (ULID ids, result.output.machine, leases, pagination)", async () => {
    const encodeUlidOp = (ms: number, suffix = "0000000000000000"): string => {
      const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
      let n = ms;
      let ts = "";
      for (let i = 0; i < 10; i++) {
        ts = alphabet[n % 32]! + ts;
        n = Math.floor(n / 32);
      }
      return `op_${ts}${suffix}`;
    };

    const t0 = Date.parse("2026-12-03T10:00:00.000Z");
    const t1 = Date.parse("2026-12-03T12:00:00.000Z"); // +2h
    const t2 = Date.parse("2026-12-03T12:30:00.000Z");
    const t3 = Date.parse("2026-12-03T13:30:00.000Z"); // +1h
    const now = new Date("2026-12-03T14:00:00.000Z");

    expect(parseOperationIdTimestampMs(encodeUlidOp(t0))).toBe(t0);
    expect(parseOperationIdTimestampMs("not-an-op")).toBeUndefined();

    const seenAfterSeq: Array<string | undefined> = [];
    const client = new SomewhereClient({
      bundleRpc: async (_method, params) => {
        if (params.view === "providers") {
          return {
            cursor: "dmn_real:1:50",
            rows: [
              {
                current: {
                  instance: "boat",
                  kind: "boat",
                  cost: { per_hour: 0.018, currency: "USD" },
                  economics: {
                    currency: "USD",
                    billing_model: "included_pool",
                    source: "api",
                    tiers: [
                      { size: "small", vcpu: 2, memory_mib: 4096, running_usd_per_hour: 0.018 },
                      { size: "default", vcpu: 4, memory_mib: 8192, running_usd_per_hour: 0.036 },
                    ],
                  },
                },
              },
              {
                current: {
                  instance: "local",
                  kind: "firecracker",
                  primary: true,
                  // Rust skips serializing empty `tiers` Vec
                  economics: {
                    currency: "USD",
                    billing_model: "local_free",
                    source: "provider_default",
                  },
                },
              },
            ],
          };
        }
        if (params.view === "operations") {
          const viewArgs = (params.arguments ?? {}) as Record<string, string>;
          seenAfterSeq.push(viewArgs.after_seq);
          if (!viewArgs.after_seq) {
            return {
              cursor: "dmn_real:1:50",
              arguments: { after_seq: 0, scan_seq: 20, has_more: true },
              rows: [
                // Dry-run create must be ignored
                {
                  id: encodeUlidOp(t0 - 60_000, "0000000000000001"),
                  seq: 10,
                  capability: "machine.create.v1",
                  state: "succeeded",
                  result: {
                    state: "succeeded",
                    output: {
                      machine: {
                        result: { machine: "boat/dry", action: "would-create", dry_run: true },
                      },
                    },
                  },
                },
                // Real swd machine.start.v1 row (no settled_at, no arguments!)
                {
                  id: encodeUlidOp(t0, "0000000000000002"),
                  seq: 12,
                  capability: "machine.start.v1",
                  state: "succeeded",
                  leases: [
                    { id: "ls_1", resource: { kind: "workflow", id: "boat/dev", generation: 1 } },
                  ],
                  result: {
                    state: "succeeded",
                    output: {
                      machine: {
                        name: "boat/dev",
                        instance: "boat",
                        changed: true,
                        state: "running",
                        row: {
                          machine: "boat/dev",
                          provider_instance: "boat",
                          memory_mib: 8192,
                          observed: "running",
                        },
                      },
                    },
                  },
                },
                // Real swd machine.stop.v1 row 2 hours later
                {
                  id: encodeUlidOp(t1, "0000000000000003"),
                  seq: 18,
                  capability: "machine.stop.v1",
                  state: "succeeded",
                  leases: [
                    { id: "ls_2", resource: { kind: "workflow", id: "boat/dev", generation: 1 } },
                  ],
                  result: {
                    state: "succeeded",
                    output: {
                      machine: {
                        name: "boat/dev",
                        instance: "boat",
                        changed: true,
                        state: "stopped",
                      },
                    },
                  },
                },
                // Local free machine with omitted economics.tiers must not throw
                {
                  id: encodeUlidOp(t0, "0000000000000004"),
                  seq: 20,
                  capability: "machine.start.v1",
                  state: "succeeded",
                  result: {
                    state: "succeeded",
                    output: {
                      machine: {
                        name: "local/box",
                        instance: "local",
                        state: "running",
                      },
                    },
                  },
                },
              ],
            };
          }
          // Page 2: machine started then deleted with bare name in output.machine.machine
          return {
            cursor: "dmn_real:1:50",
            arguments: { after_seq: 20, scan_seq: 30, has_more: false },
            rows: [
              {
                id: encodeUlidOp(t2, "0000000000000005"),
                seq: 25,
                capability: "machine.start.v1",
                state: "succeeded",
                result: {
                  state: "succeeded",
                  output: {
                    machine: {
                      name: "boat/ephemeral",
                      instance: "boat",
                      state: "running",
                      row: { machine: "boat/ephemeral", provider_instance: "boat", memory_mib: 4096 },
                    },
                  },
                },
              },
              {
                id: encodeUlidOp(t3, "0000000000000006"),
                seq: 30,
                capability: "machine.delete.v1",
                state: "succeeded",
                result: {
                  state: "succeeded",
                  output: {
                    machine: { machine: "ephemeral", deleted: true },
                  },
                },
              },
            ],
          };
        }
        return { rows: [] };
      },
    });

    const report = await client.estimateJournalSpend(now);
    expect(seenAfterSeq).toEqual([undefined, "20"]);
    expect(report.degraded).toBeUndefined();

    const dev = report.entries.find((e) => e.machine === "boat/dev");
    expect(dev).toEqual({
      machine: "boat/dev",
      provider: "boat",
      runningHours: 2,
      hourlyUsd: 0.036,
      estimatedUsd: 0.072,
      billingModel: "included_pool",
    });

    const eph = report.entries.find((e) => e.machine === "boat/ephemeral");
    expect(eph).toEqual({
      machine: "boat/ephemeral",
      provider: "boat",
      runningHours: 1,
      hourlyUsd: 0.018,
      estimatedUsd: 0.018,
      billingModel: "included_pool",
    });

    const local = report.entries.find((e) => e.machine === "local/box");
    expect(local?.estimatedUsd).toBe(0);
    expect(local?.billingModel).toBe("local_free");
    expect(report.entries.some((e) => e.machine === "boat/dry")).toBe(false);
    expect(report.totalEstimatedUsd).toBe(0.09);
  });

  test("listProviders({ refresh: true }) passes max_age and wait parameters to swd", async () => {
    const seenUrls: string[] = [];
    const dir = mkdtempSync(join(tmpdir(), "forge-client-prov-refresh-"));
    const srv = await startTestUnixServer(dir, (req, res) => {
      seenUrls.push(req.url ?? "");
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          cursor: "dmn_p:1:1",
          rows: [{ current: { instance: "boat", kind: "boat", health: "ok" } }],
        }),
      );
    });
    try {
      const client = new SomewhereClient({ socketPath: srv.socketPath });
      const rows = await client.listProviders({ refresh: true, waitSeconds: 7 });
      expect(rows).toHaveLength(1);
      expect(seenUrls[0]).toContain("max_age=0");
      expect(seenUrls[0]).toContain("wait=7");
    } finally {
      await srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("plain Node.js 22+/26 imports @somewhere/client directly in strip-only mode", () => {
    const probe = spawnSync("node", ["--version"], { encoding: "utf8" });
    if (probe.status !== 0) {
      return; // Node not installed in this environment
    }
    const major = Number((probe.stdout.trim().match(/^v(\d+)/) ?? [])[1] ?? 0);
    if (major < 22) {
      return;
    }

    const clientEntry = resolve(dirname(fileURLToPath(import.meta.url)), "../src/index.ts");
    const script = `
      import * as mod from ${JSON.stringify(clientEntry)};
      const digest = mod.canonicalDigest({ b: 1, a: [true, null, "ok"] });
      if (!digest.startsWith("sha256:") || digest.length !== 71) throw new Error("bad digest: " + digest);
      const parsed = mod.parseCursor("dmn_node:2:42");
      if (!parsed || parsed.seq !== 42) throw new Error("bad cursor");
      const tier = mod.selectPriceTier({ currency: "USD", billing_model: "local_free", source: "provider_default" });
      if (tier !== undefined) throw new Error("expected undefined tier");
      const client = new mod.SomewhereClient({
        bundleRpc: async (_m, params) => {
          if (params.view === "providers") {
            return { rows: [{ current: { instance: "boat", kind: "boat", cost: { per_hour: 0.5, currency: "USD" } } }] };
          }
          if (params.view === "operations") {
            return {
              rows: [{
                id: "op_01KBE800000000000000000000",
                state: "succeeded",
                capability: "machine.start.v1",
                result: { output: { machine: { name: "boat/n1", instance: "boat", state: "running" } } }
              }]
            };
          }
          return { rows: [] };
        }
      });
      const ts = mod.parseOperationIdTimestampMs("op_01KBE800000000000000000000");
      const report = await client.estimateJournalSpend(new Date(ts + 3_600_000));
      if (report.totalEstimatedUsd !== 0.5) throw new Error("expected 0.5, got " + report.totalEstimatedUsd);
      console.log(JSON.stringify({ ok: true, digest, total: report.totalEstimatedUsd }));
    `;
    const run = spawnSync("node", ["--input-type=module", "-e", script], { encoding: "utf8" });
    if (run.status !== 0) {
      throw new Error(`plain node import failed (exit ${run.status}):\n${run.stderr}\n${run.stdout}`);
    }
    const out = JSON.parse(run.stdout.trim()) as { ok: boolean; digest: string; total: number };
    expect(out.ok).toBe(true);
    expect(out.digest).toBe(canonicalDigest({ a: [true, null, "ok"], b: 1 }));
    expect(out.total).toBe(0.5);
    expect(selectPriceTier({ currency: "USD", billing_model: "local_free", source: "provider_default" })).toBeUndefined();
  });

  test("estimateJournalSpend handles verbatim live /v1/views/operations rows without arguments or result.output wrapper", async () => {
    const encodeLiveUlidOp = (ms: number, suffix = "0000000000000000"): string => {
      const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
      let n = ms;
      let ts = "";
      for (let i = 0; i < 10; i++) {
        ts = alphabet[n % 32]! + ts;
        n = Math.floor(n / 32);
      }
      return `op_${ts}${suffix}`;
    };
    const t0 = Date.UTC(2026, 11, 4, 1, 0, 0);
    const t1 = t0 + 2 * 3_600_000;
    const t2 = t0 + 3 * 3_600_000;
    const client = new SomewhereClient({
      bundleRpc: async (_m, params) => {
        if (params.view === "providers") {
          return {
            rows: [
              {
                current: {
                  instance: "fake",
                  kind: "fake",
                  cost: { per_hour: 0.4, currency: "USD" },
                },
              },
            ],
          };
        }
        if (params.view === "operations") {
          return {
            rows: [
              // Verbatim live swd shape for machine.start.v1 (no arguments, leases: [], result.machine object)
              {
                id: encodeLiveUlidOp(t0, "0000000000000001"),
                seq: 10,
                capability: "machine.start.v1",
                state: "succeeded",
                leases: [],
                result: {
                  changed: true,
                  machine: {
                    changed: true,
                    instance: "fake",
                    name: "fake/f01-box",
                    state: "running",
                    row: { machine: "fake/f01-box", provider_instance: "fake", observed: "running" },
                  },
                },
              },
              // Verbatim live swd shape for machine.stop.v1 2 hours later
              {
                id: encodeLiveUlidOp(t1, "0000000000000002"),
                seq: 11,
                capability: "machine.stop.v1",
                state: "succeeded",
                leases: [],
                result: {
                  changed: true,
                  machine: {
                    changed: true,
                    instance: "fake",
                    name: "fake/f01-box",
                    state: "stopped",
                  },
                },
              },
              // Verbatim live swd shape for machine.create.v1 (result.result.machine)
              {
                id: encodeLiveUlidOp(t1, "0000000000000003"),
                seq: 12,
                capability: "machine.create.v1",
                state: "succeeded",
                leases: [],
                result: {
                  result: {
                    machine: "fake/created-box",
                    instance: "fake",
                    action: "created",
                    state: "running",
                  },
                },
              },
            ],
          };
        }
        return { rows: [] };
      },
    });

    const report = await client.estimateJournalSpend(new Date(t2));
    const started = report.entries.find((e) => e.machine === "fake/f01-box");
    const created = report.entries.find((e) => e.machine === "fake/created-box");
    expect(started).toBeDefined();
    expect(started?.runningHours).toBeCloseTo(2, 4);
    expect(started?.estimatedUsd).toBeCloseTo(0.8, 4);
    expect(created).toBeDefined();
    expect(created?.runningHours).toBeCloseTo(1, 4);
    expect(created?.estimatedUsd).toBeCloseTo(0.4, 4);
    expect(report.totalEstimatedUsd).toBeCloseTo(1.2, 4);
  });

  test("ensureMachine parses live daemon result.machine object without calling extra machine.start.v1", async () => {
    const submitted: string[] = [];
    const client = new SomewhereClient({
      bundleRpc: async (method, params) => {
        if (method === "host.view") {
          if (params.view === "registry") {
            return {
              rows: [
                { capability: "machine.create.v1", schema_in: "sha256:create" },
                { capability: "machine.start.v1", schema_in: "sha256:start" },
              ],
            };
          }
          if (params.view === "machines") {
            return { rows: [] };
          }
          if (params.view === "providers") {
            return { rows: [{ current: { instance: "fake", kind: "fake" } }] };
          }
          return { rows: [] };
        }
        if (method === "host.invoke") {
          submitted.push(String(params.capability));
          return {
            id: "op_01KBE800000000000000000099",
            capability: params.capability,
            state: "succeeded",
            result: {
              machine: {
                name: "fake/live-box",
                instance: "fake",
                state: "running",
                row: { machine: "fake/live-box", observed: "running" },
              },
            },
          };
        }
        return {};
      },
    });

    const ensured = await client.ensureMachine({ name: "live-box", provider: "fake" });
    expect(ensured.machine).toBe("fake/live-box");
    expect(ensured.state).toBe("running");
    expect(submitted).toEqual(["machine.create.v1"]);
  });

  test("getOperation and waitOperation send hydrate_max_bytes=4194304, skip evidence when hydrated inline, honor rawResults, and fall back for >4MiB output_artifact", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-client-hydrate-"));
    const opUrls: string[] = [];
    let evidenceReads = 0;
    let oversize = false;
    let waitPolls = 0;

    const srv = await startTestUnixServer(dir, (req, res) => {
      const fullUrl = req.url ?? "";
      const [path, rawQuery = ""] = fullUrl.split("?", 2);
      const params = new URLSearchParams(rawQuery);
      res.writeHead(200, { "content-type": "application/json" });

      if (path === "/v1/operations/op_hyd_1") {
        opUrls.push(fullUrl);
        const hydLimit = params.get("hydrate_max_bytes");
        if (hydLimit && !oversize) {
          res.end(
            JSON.stringify({
              id: "op_hyd_1",
              state: "succeeded",
              capability: "machine.exec.v1",
              result: {
                summary: "ok",
                status: 0,
                stdout: "inline-server-output",
                stderr: "",
              },
            }),
          );
          return;
        }
        res.end(
          JSON.stringify({
            id: "op_hyd_1",
            state: "succeeded",
            capability: "machine.exec.v1",
            result: {
              summary: "ok",
              output_artifact: "ev_big_1",
              artifacts: [{ reference: "ev_big_1" }],
            },
          }),
        );
        return;
      }

      if (path === "/v1/operations/op_wait_hyd") {
        opUrls.push(fullUrl);
        waitPolls += 1;
        res.end(
          JSON.stringify({
            id: "op_wait_hyd",
            state: waitPolls < 2 ? "running" : "succeeded",
            capability: "machine.exec.v1",
            result:
              waitPolls < 2
                ? undefined
                : { summary: "ok", status: 0, stdout: "waited-inline", stderr: "" },
          }),
        );
        return;
      }

      if (path === "/v1/views/evidence") {
        evidenceReads += 1;
        res.end(
          JSON.stringify({
            cursor: `dmn_hyd:1:${10 + evidenceReads}`,
            rows: [
              { selector: "/status", value: 0 },
              { selector: "/stdout", value: "fallback-evidence-output" },
              { selector: "/stderr", value: "" },
            ],
          }),
        );
        return;
      }

      res.end("{}");
    });

    try {
      const client = new SomewhereClient({ socketPath: srv.socketPath });

      // (a) Default getOperation passes hydrate_max_bytes=4194304 and makes 0 evidence reads when hydrated inline.
      const inlineOp = await client.getOperation("op_hyd_1");
      expect(inlineOp.result?.stdout).toBe("inline-server-output");
      expect(inlineOp.result?.output_artifact).toBeUndefined();
      expect(opUrls[0]).toBe("/v1/operations/op_hyd_1?hydrate_max_bytes=4194304");
      expect(evidenceReads).toBe(0);

      // (b) rawResults omits hydrate_max_bytes and leaves output_artifact untouched without evidence reads.
      const rawOp = await client.getOperation("op_hyd_1", { rawResults: true });
      expect(rawOp.result?.output_artifact).toBe("ev_big_1");
      expect(opUrls[1]).toBe("/v1/operations/op_hyd_1");
      expect(evidenceReads).toBe(0);

      // (c) Unhydrated output_artifact (>4MiB) falls back to evidence seamlessly.
      oversize = true;
      const fallbackOp = await client.getOperation("op_hyd_1");
      expect(fallbackOp.result?.stdout).toBe("fallback-evidence-output");
      expect(fallbackOp.result?.output_artifact).toBeUndefined();
      expect(opUrls[2]).toBe("/v1/operations/op_hyd_1?hydrate_max_bytes=4194304");
      expect(evidenceReads).toBe(1);

      // (d) waitOperation passes hydrate_max_bytes=4194304 on every poll and returns inline output in 0 evidence reads.
      const waited = await client.waitOperation("op_wait_hyd", { pollMs: 5, maxPollMs: 10 });
      expect(waited.state).toBe("succeeded");
      expect(waited.result?.stdout).toBe("waited-inline");
      expect(opUrls.slice(3)).toEqual([
        "/v1/operations/op_wait_hyd?hydrate_max_bytes=4194304",
        "/v1/operations/op_wait_hyd?hydrate_max_bytes=4194304",
      ]);
      expect(evidenceReads).toBe(1);
    } finally {
      await srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("readEvidenceObject re-reads shortened >8KiB members cleanly, leaves output_artifact intact on unresolved truncation, and propagates AbortSignal", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-client-ev-preview-"));
    const fullStdout = "A".repeat(6000) + "B".repeat(6000); // 12 KiB (> 8 KiB preview cap)
    const previewStdout = `${"A".repeat(4000)}[truncated; 4000 bytes omitted]${"B".repeat(4000)}`;
    let failContinuation = false;
    let abortOnEvidence: AbortController | undefined;
    const seenSelectors: string[] = [];

    const srv = await startTestUnixServer(dir, (req, res) => {
      const fullUrl = req.url ?? "";
      const [path, rawQuery = ""] = fullUrl.split("?", 2);
      const params = new URLSearchParams(rawQuery);
      res.writeHead(200, { "content-type": "application/json" });

      if (path === "/v1/operations/op_big_ev") {
        res.end(
          JSON.stringify({
            id: "op_big_ev",
            state: "succeeded",
            capability: "machine.exec.v1",
            result: {
              summary: "spilled >4MiB",
              output_artifact: "ev_large_1",
              artifacts: [{ reference: "ev_large_1" }],
            },
          }),
        );
        return;
      }

      if (path === "/v1/views/evidence") {
        const selector = params.get("selector") ?? "/";
        const cursor = params.get("cursor") ?? "";
        seenSelectors.push(`${selector}${cursor ? `@${cursor}` : ""}`);

        if (abortOnEvidence) {
          abortOnEvidence.abort();
          // Delay response slightly so client abort fires before server finishes.
          setTimeout(() => {
            if (!res.writableEnded) res.end(JSON.stringify({ rows: [] }));
          }, 50);
          return;
        }

        if (selector === "/") {
          res.end(
            JSON.stringify({
              cursor: "dmn_ev:1:20",
              coverage: [{ source: "evidence", complete: false }],
              omissions: {
                bytes: 4000,
                detail:
                  "Inline evidence exceeded the 8192-byte budget (4000 bytes omitted); read sw://evidence/ev_large_1?selector=/stdout for chunked output.",
              },
              rows: [
                { selector: "/status", value: 0 },
                { selector: "/stdout", value: previewStdout },
                { selector: "/stderr", value: "" },
              ],
            }),
          );
          return;
        }

        if (selector === "/stdout") {
          if (failContinuation) {
            // Return an unresolved continuation with empty rows on page 2.
            if (!cursor) {
              res.end(
                JSON.stringify({
                  cursor: "dmn_ev:1:21",
                  rows: [{ selector: "/stdout", offset: 0, text: fullStdout.slice(0, 6000) }],
                  omissions: {
                    continuation: "page-2",
                    detail: "Parts of ev_large_1 past the budget; read on from the continuation.",
                  },
                }),
              );
              return;
            }
            res.end(
              JSON.stringify({
                cursor: "dmn_ev:1:22",
                rows: [],
                omissions: {
                  continuation: "page-2",
                  detail: "Parts of ev_large_1 past the budget; read on from the continuation.",
                },
              }),
            );
            return;
          }

          if (!cursor) {
            res.end(
              JSON.stringify({
                cursor: "dmn_ev:1:21",
                rows: [{ selector: "/stdout", offset: 0, text: fullStdout.slice(0, 6000) }],
                omissions: {
                  continuation: "stdout-p2",
                  detail: "Parts of ev_large_1 past the budget; read on from the continuation.",
                },
              }),
            );
            return;
          }
          res.end(
            JSON.stringify({
              cursor: "dmn_ev:1:22",
              rows: [{ selector: "/stdout", offset: 6000, text: fullStdout.slice(6000) }],
            }),
          );
          return;
        }

        if (selector === "/stderr") {
          res.end(
            JSON.stringify({
              cursor: "dmn_ev:1:23",
              rows: [{ selector: "/stderr", value: "" }],
            }),
          );
          return;
        }
      }

      res.end("{}");
    });

    try {
      const client = new SomewhereClient({ socketPath: srv.socketPath });

      // (a) Shortened >8KiB preview at "/" re-reads "/stdout" across continuation pages -> full 12 KiB output!
      const hydrated = await client.getOperation("op_big_ev");
      expect(hydrated.result?.stdout).toBe(fullStdout);
      expect(hydrated.result?.status).toBe(0);
      expect(hydrated.result?.output_artifact).toBeUndefined();
      expect(seenSelectors).toContain("/stdout");
      expect(seenSelectors).toContain("/stdout@stdout-p2");

      // (b) When continuation remains truncated, output_artifact stays intact and preview is NOT merged.
      failContinuation = true;
      const intact = await client.getOperation("op_big_ev");
      expect(intact.result?.output_artifact).toBe("ev_large_1");
      expect(intact.result?.stdout).toBeUndefined();

      // (c) AbortSignal cancellation during evidence hydration re-throws instead of swallowing.
      failContinuation = false;
      const ac = new AbortController();
      abortOnEvidence = ac;
      await expect(client.getOperation("op_big_ev", { signal: ac.signal })).rejects.toMatchObject({
        code: "SW_REQUEST_ABORTED",
      });
    } finally {
      await srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("getOperation and waitOperation work over Bundle Protocol 2 with top-level operation field and ViewPage unwrapping", async () => {
    const rpcCalls: Array<{ method: string; params: Record<string, unknown> }> = [];
    let opPollCount = 0;

    const client = new SomewhereClient({
      context: "work-ctx",
      bundleRpc: async (method, params) => {
        rpcCalls.push({ method, params });
        if (method === "host.view" && params.view === "operation") {
          // Protocol 2 host.view MUST pass top-level `operation` (NOT `arguments.operation`).
          expect(params.operation).toBe("op_p2_1");
          expect(params.arguments).toBeUndefined();
          opPollCount += 1;
          return {
            view: "operation",
            cursor: `dmn_p2:1:${10 + opPollCount}`,
            rows: [
              {
                id: "op_p2_1",
                capability: "machine.exec.v1",
                state: opPollCount < 2 ? "running" : "succeeded",
                result:
                  opPollCount < 2
                    ? undefined
                    : {
                        summary: "spilled over p2",
                        output_artifact: "ev_p2_out",
                        artifacts: [{ reference: "ev_p2_out" }],
                      },
              },
            ],
          };
        }
        if (method === "host.view" && params.view === "evidence") {
          return {
            view: "evidence",
            cursor: "dmn_p2:1:20",
            rows: [
              { selector: "/status", value: 0 },
              { selector: "/stdout", value: "p2-hydrated-stdout" },
            ],
          };
        }
        return {};
      },
    });

    const waited = await client.waitOperation("op_p2_1", { pollMs: 5, maxPollMs: 10 });
    expect(waited.id).toBe("op_p2_1");
    expect(waited.state).toBe("succeeded");
    expect(waited.result?.stdout).toBe("p2-hydrated-stdout");
    expect(waited.result?.output_artifact).toBeUndefined();
    expect(opPollCount).toBe(2);

    const direct = await client.getOperation("op_p2_1", { rawResults: true });
    expect(direct.id).toBe("op_p2_1");
    expect(direct.result?.output_artifact).toBe("ev_p2_out");
    expect(rpcCalls.every((c) => c.params.context === "work-ctx")).toBe(true);
  });

  test("submitIntent sends hydrate_max_bytes=4194304 by default and omits it when rawResults is true", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-client-intent-hyd-"));
    const intentUrls: string[] = [];
    const srv = await startTestUnixServer(dir, (req, res) => {
      const fullUrl = req.url ?? "";
      const [path] = fullUrl.split("?", 2);
      res.writeHead(200, { "content-type": "application/json" });
      if (path === "/v1/daemon") {
        res.end(JSON.stringify({ arguments: { daemon: "dmn_i_1" } }));
        return;
      }
      if (path === "/v1/views/registry") {
        res.end(
          JSON.stringify({
            cursor: "dmn_i_1:1:1",
            rows: [{ capability: "machine.exec.v1", schema_in: "sha256:exec" }],
          }),
        );
        return;
      }
      if (path === "/v1/intents") {
        intentUrls.push(fullUrl);
        res.end(
          JSON.stringify({
            id: "op_int_1",
            state: "succeeded",
            capability: "machine.exec.v1",
            result: { summary: "ok", status: 0, stdout: "inline-from-submit" },
          }),
        );
        return;
      }
      res.end("{}");
    });

    try {
      const client = new SomewhereClient({ socketPath: srv.socketPath });
      const op1 = await client.submitIntent("machine.exec.v1", { machine: "m1", argv: ["true"] });
      expect(op1.result?.stdout).toBe("inline-from-submit");
      await client.submitIntent(
        "machine.exec.v1",
        { machine: "m1", argv: ["true"] },
        { rawResults: true },
      );
      expect(intentUrls).toEqual(["/v1/intents?hydrate_max_bytes=4194304", "/v1/intents"]);
    } finally {
      await srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// Keep Chunk referenced only if needed; ensure zero unused import warnings.
void Chunk;
void UnixSocketTransport;
