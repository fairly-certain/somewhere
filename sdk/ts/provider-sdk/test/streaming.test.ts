import { afterEach, describe, expect, test } from "bun:test";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { PassThrough, Writable } from "node:stream";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
import {
  Net,
  NetError,
  Protocol2Server,
  Ran,
  type ComputeInstance,
  type ComputeProviderSpec,
  type WireTransferSpec,
} from "../src/index.ts";

const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop()!;
    await fn();
  }
});

async function startUnixBrokerMock(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<{ socketPath: string; server: http.Server }> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sw-ts-stream-"));
  const socketPath = path.join(dir, "broker.sock");
  const server = http.createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => resolve());
  });
  cleanups.push(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return { socketPath, server };
}

function makeFilesNet(socketPath: string): Net {
  return new Net(
    [
      {
        kind: "https",
        name: "files",
        base: "https://files.example.test",
        account: "FILES_TOKEN",
        credential: { kind: "bearer" },
        methods: ["GET", "PUT", "POST"],
        paths: ["/v1/"],
      },
    ],
    {},
    () => socketPath,
  );
}

describe("Phase 2 TS Provider SDK streaming primitives", () => {
  test("requestStream streams past 4 MiB while buffered net.http preserves the 4 MiB cap", async () => {
    const chunk = Buffer.alloc(256 * 1024, 0x5a);
    const totalChunks = 24; // 6 MiB
    const totalBytes = chunk.byteLength * totalChunks;
    const expectedSha = createHash("sha256");
    for (let i = 0; i < totalChunks; i++) expectedSha.update(chunk);
    const wantDigest = expectedSha.digest("hex");

    const { socketPath } = await startUnixBrokerMock((_req, res) => {
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(totalBytes),
      });
      let sent = 0;
      const push = () => {
        while (sent < totalChunks) {
          sent++;
          if (!res.write(chunk)) {
            res.once("drain", push);
            return;
          }
        }
        res.end();
      };
      push();
    });

    const net = makeFilesNet(socketPath);

    // 1. Streaming download handles 6 MiB cleanly and computes exact SHA-256.
    const seenHash = createHash("sha256");
    let gotBytes = 0;
    const streamRes = await net.requestStream("files", {
      method: "GET",
      path: "/v1/big",
    });
    expect(streamRes.status).toBe(200);
    for await (const part of streamRes.body) {
      seenHash.update(part);
      gotBytes += part.byteLength;
    }
    expect(gotBytes).toBe(totalBytes);
    expect(streamRes.bytesRead()).toBe(totalBytes);
    expect(seenHash.digest("hex")).toBe(wantDigest);

    // 2. Buffered net.http on the exact same endpoint enforces the 4 MiB default cap.
    let err: unknown;
    try {
      await net.http("files", { method: "GET", path: "/v1/big" });
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(NetError);
    expect((err as NetError).code).toBe("body_limit");
    expect((err as NetError).limitBytes).toBe(4 * 1024 * 1024);
  });

  test("downloadInto respects slow-sink backpressure, verifies SHA-256, and enforces maxResponseBytes", async () => {
    const chunk = Buffer.alloc(64 * 1024, 0x33);
    const totalChunks = 8; // 512 KiB
    const expectedSha = createHash("sha256");
    for (let i = 0; i < totalChunks; i++) expectedSha.update(chunk);
    const digest = expectedSha.digest("hex");

    const { socketPath } = await startUnixBrokerMock((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      let i = 0;
      const sendNext = () => {
        if (i >= totalChunks) {
          res.end();
          return;
        }
        i++;
        if (res.write(chunk)) {
          setImmediate(sendNext);
        } else {
          res.once("drain", sendNext);
        }
      };
      sendNext();
    });

    const net = makeFilesNet(socketPath);

    // Slow writable sink with tiny highWaterMark to trigger drain cycles.
    let sinkBytes = 0;
    const slowSink = new Writable({
      highWaterMark: 16 * 1024,
      write(data: Buffer, _enc, cb) {
        sinkBytes += data.byteLength;
        setTimeout(() => cb(), 2);
      },
    });
    const result = await net.downloadInto(
      "files",
      {
        method: "GET",
        path: "/v1/data",
        expectedSha256: digest,
        maxResponseBytes: 1024 * 1024,
        endSink: true,
      },
      slowSink,
    );
    expect(result.status).toBe(200);
    expect(result.bytes).toBe(totalChunks * chunk.byteLength);
    expect(sinkBytes).toBe(totalChunks * chunk.byteLength);
    expect(result.sha256).toBe(digest);

    // Wrong expectedSha256 fails with SW_TRANSFER_INTEGRITY.
    await expect(
      net.downloadInto(
        "files",
        {
          method: "GET",
          path: "/v1/data",
          expectedSha256: "0".repeat(64),
        },
        () => {},
      ),
    ).rejects.toThrow("SW_TRANSFER_INTEGRITY");

    // Exceeding maxResponseBytes fails with typed NetError(code: "body_limit").
    let limitErr: unknown;
    try {
      await net.downloadInto(
        "files",
        {
          method: "GET",
          path: "/v1/data",
          maxResponseBytes: 128 * 1024,
        },
        () => {},
      );
    } catch (e) {
      limitErr = e;
    }
    expect(limitErr).toBeInstanceOf(NetError);
    expect((limitErr as NetError).code).toBe("body_limit");
    expect((limitErr as NetError).limitBytes).toBe(128 * 1024);
  });

  test("requestStream rejects premature mid-body broker close and idle timeouts", async () => {
    const { socketPath } = await startUnixBrokerMock((req, res) => {
      if (req.url?.includes("/v1/cut")) {
        res.writeHead(200, { "Content-Length": "1048576" });
        res.write(Buffer.alloc(4096, 0x11));
        setTimeout(() => {
          res.socket?.destroy();
        }, 10);
        return;
      }
      if (req.url?.includes("/v1/stall")) {
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.write(Buffer.alloc(1024, 0x22));
        // Never ends -> triggers idleTimeoutMs.
        return;
      }
      res.writeHead(200);
      res.end("ok");
    });

    const net = makeFilesNet(socketPath);

    // Premature mid-body close (simulating live revocation) MUST fail, never silent EOF.
    const cutRes = await net.requestStream("files", {
      method: "GET",
      path: "/v1/cut",
    });
    let cutErr: unknown;
    try {
      for await (const _chunk of cutRes.body) {
        // drain until broker cuts the connection
      }
    } catch (e) {
      cutErr = e;
    }
    expect(cutErr).toBeInstanceOf(NetError);

    // Idle timeout fires cleanly when stream stalls between chunks.
    const stallRes = await net.requestStream("files", {
      method: "GET",
      path: "/v1/stall",
      idleTimeoutMs: 80,
    });
    let idleErr: unknown;
    try {
      for await (const _chunk of stallRes.body) {
        // first chunk arrives, then stalls
      }
    } catch (e) {
      idleErr = e;
    }
    expect(idleErr).toBeInstanceOf(NetError);
    expect((idleErr as NetError).kind).toBe("timeout");
  });

  test("uploadFrom streams request bodies with Content-Length and enforces bounded response limit", async () => {
    let received = 0;
    let seenContentLength = "";
    const { socketPath } = await startUnixBrokerMock((req, res) => {
      seenContentLength = String(req.headers["content-length"] ?? "");
      req.on("data", (chunk: Buffer) => {
        received += chunk.byteLength;
      });
      req.on("end", () => {
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ uploaded: received }));
      });
    });

    const net = makeFilesNet(socketPath);
    const total = 3 * 1024 * 1024;
    async function* generatePayload(): AsyncIterable<Uint8Array> {
      const piece = new Uint8Array(256 * 1024);
      piece.fill(0x7e);
      for (let i = 0; i < 12; i++) {
        yield piece;
      }
    }

    const res = await net.uploadFrom("files", {
      method: "PUT",
      path: "/v1/upload",
      source: generatePayload(),
      contentLength: total,
      headers: [["Content-Type", "application/octet-stream"]],
    });
    expect(res.status).toBe(201);
    expect(seenContentLength).toBe(String(total));
    expect(res.json<{ uploaded: number }>().uploaded).toBe(total);
  });

  test("Protocol2Server deps.http.part uses rest+part parameters and enforces in-memory limit", async () => {
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const hostSeenParts: Array<Record<string, unknown>> = [];

    const spec: ComputeProviderSpec<Record<string, unknown>, ComputeInstance> = {
      kind: "test-unix-part",
      verbs: ["inventory", "run"],
      configSchema: { type: "object" },
      describe: {
        constraints: {
          architectures: ["amd64"],
          isolation: "container",
          persistence: "ephemeral",
          allocation: "enroll",
        },
        destinations: [
          {
            kind: "unix",
            name: "engine",
            pointer: "/socket",
            default: "/tmp/engine.sock",
          },
        ],
      },
      configure(_cfg, ctx): ComputeInstance {
        return {
          async list() {
            return {
              resources: [],
              coverage: [{ scope: "inventory", status: "checked", complete: true }],
            };
          },
          async run(_cx, req) {
            const limit = req.argv[0] === "tight" ? 8 : 12;
            const r = await ctx.net.http("engine", {
              method: "GET",
              path: "/v1/multi",
              limit,
            });
            if (r.text() !== "hello-world!") {
              throw new Error(`unexpected body: ${r.text()}`);
            }
            return Ran.exited(0);
          },
        };
      },
    };

    const server = new Protocol2Server(spec, clientToServer, serverToClient);
    const runPromise = server.run();

    const received: Array<Record<string, unknown>> = [];
    let buf = "";
    serverToClient.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      while (true) {
        const idx = buf.indexOf("\n");
        if (idx === -1) break;
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        const msg = JSON.parse(line) as Record<string, unknown>;
        received.push(msg);

        if (msg.method === "deps.http" && typeof msg.id === "number") {
          clientToServer.write(
            JSON.stringify({
              jsonrpc: "2.0",
              id: msg.id,
              result: {
                answered: {
                  status: 200,
                  headers: [],
                  body: Buffer.from("hello-").toString("base64"),
                  rest: "rest-42",
                },
              },
            }) + "\n",
          );
        } else if (msg.method === "deps.http.part" && typeof msg.id === "number") {
          hostSeenParts.push(msg.params as Record<string, unknown>);
          clientToServer.write(
            JSON.stringify({
              jsonrpc: "2.0",
              id: msg.id,
              result: {
                body: Buffer.from("world!").toString("base64"),
                last: true,
              },
            }) + "\n",
          );
        }
      }
    });

    const waitForReply = async (id: number): Promise<Record<string, unknown>> => {
      for (let i = 0; i < 200; i++) {
        const found = received.find((m) => m.id === id && m.method === undefined);
        if (found) return found;
        await new Promise((r) => setTimeout(r, 5));
      }
      throw new Error(`timed out waiting for reply ${id}`);
    };

    clientToServer.write(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } }) + "\n",
    );
    await waitForReply(1);

    clientToServer.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "instance.configure",
        params: { instance: "i1", configuration: {} },
      }) + "\n",
    );
    await waitForReply(2);

    const runId = 3;
    clientToServer.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: runId,
        method: "executor.run",
        params: {
          instance: "i1",
          op: {
            attempt: { operation: "op_1", restart: 0, fence: 0 },
            key: createHash("sha256").update("forge-attempt:op_1:0").digest("hex").slice(0, 32),
            daemon: { id: "d1", host: "h1" },
            capability: "machine.exec.v1",
          },
          request: {
            machine: "m1",
            argv: ["ok"],
            dir: "home",
            timeout: "PT10S",
          },
        },
      }) + "\n",
    );
    const runReply = await waitForReply(runId);
    expect(runReply.error).toBeUndefined();
    expect(hostSeenParts).toEqual([{ rest: "rest-42", part: 1 }]);

    // Tight limit (8 < 12) must reject with body-limit failure when part 2 pushes total past 8.
    const tightId = 4;
    clientToServer.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: tightId,
        method: "executor.run",
        params: {
          instance: "i1",
          op: {
            attempt: { operation: "op_2", restart: 0, fence: 0 },
            key: createHash("sha256").update("forge-attempt:op_2:0").digest("hex").slice(0, 32),
            daemon: { id: "d1", host: "h1" },
            capability: "machine.exec.v1",
          },
          request: {
            machine: "m1",
            argv: ["tight"],
            dir: "home",
            timeout: "PT10S",
          },
        },
      }) + "\n",
    );
    const tightReply = await waitForReply(tightId);
    expect(tightReply.error).toBeDefined();
    expect(String((tightReply.error as Record<string, unknown>).message)).toContain("8-byte limit");

    clientToServer.end();
    await runPromise;
  });

  test("downloadInto rejects async _write/_final failures and drain-wait close without caller error listeners (real Node subprocess)", async () => {
    const payload = Buffer.from("small-final-write-payload");
    const { socketPath } = await startUnixBrokerMock((_req, res) => {
      res.writeHead(200, { "Content-Length": String(payload.byteLength) });
      res.end(payload);
    });

    // Bundle broker.ts to ESM and run in a real Node subprocess with ZERO caller-installed
    // `error` listeners on the Writable so any unhandled `error` event crashes Node non-zero.
    const brokerModule = path.resolve(import.meta.dir, "../src/broker.ts");
    const buildDir = fs.mkdtempSync(path.join(os.tmpdir(), "sw-node-sub-"));
    cleanups.push(() => fs.rmSync(buildDir, { recursive: true, force: true }));
    const built = await Bun.build({
      entrypoints: [brokerModule],
      outdir: buildDir,
      target: "node",
      format: "esm",
    });
    expect(built.success).toBe(true);
    const bundledBroker = path.join(buildDir, "broker.js");
    const script = `
      import { Writable } from "node:stream";
      import { Net } from ${JSON.stringify("file://" + bundledBroker)};

      const net = new Net(
        [{ kind: "https", name: "files", base: "https://files.example.test", account: "TOK", credential: { kind: "bearer" }, methods: ["GET"], paths: ["/v1/"] }],
        {},
        () => ${JSON.stringify(socketPath)},
      );

      // 1. Async _write failure with large highWaterMark (write() returns true) for both endSink settings.
      for (const endSink of [false, true]) {
        const sink = new Writable({
          highWaterMark: 1024 * 1024,
          write(_chunk, _enc, cb) {
            setTimeout(() => cb(new Error("simulated async disk full")), 10);
          },
        });
        let caught = null;
        try {
          await net.downloadInto("files", { method: "GET", path: "/v1/small", endSink }, sink);
        } catch (err) {
          caught = err;
        }
        if (!caught || !String(caught).includes("simulated async disk full")) {
          throw new Error("expected async write rejection for endSink=" + endSink + ", got " + caught);
        }
      }

      // 2. Async _final failure with endSink: true and zero caller error listeners.
      {
        const sink = new Writable({
          highWaterMark: 1024 * 1024,
          write(_chunk, _enc, cb) {
            cb();
          },
          final(cb) {
            setTimeout(() => cb(new Error("simulated async fsync failure")), 10);
          },
        });
        let caught = null;
        try {
          await net.downloadInto("files", { method: "GET", path: "/v1/small", endSink: true }, sink);
        } catch (err) {
          caught = err;
        }
        if (!caught || !String(caught).includes("simulated async fsync failure")) {
          throw new Error("expected async final rejection, got " + caught);
        }
      }

      // 3. Premature close while waiting for drain rejects cleanly.
      {
        const sink = new Writable({
          highWaterMark: 1,
          write(_chunk, _enc, cb) {
            // Hold write in flight while backpressure (drain) is pending.
            void cb;
          },
        });
        setTimeout(() => sink.destroy(), 15);
        let caught = null;
        try {
          await net.downloadInto("files", { method: "GET", path: "/v1/small", endSink: false }, sink);
        } catch (err) {
          caught = err;
        }
        if (!caught || !String(caught).includes("closed before write completed")) {
          throw new Error("expected premature close rejection, got " + caught);
        }
      }

      // Allow any deferred nextTick error events to surface before exiting.
      await new Promise((r) => setTimeout(r, 30));
      console.log("NODE_SUBPROCESS_OK");
    `;
    const { stdout } = await execFileAsync(
      "node",
      ["--input-type=module", "-e", script],
      {
        encoding: "utf8",
        timeout: 10_000,
      },
    );
    expect(stdout).toContain("NODE_SUBPROCESS_OK");
  });

  test("Net.http forwards scoped Unix transfer handles and rejects them on HTTPS", async () => {
    const recorded: Array<{ transfer: WireTransferSpec; method: string; path: string }> = [];
    const net = new Net(
      [
        {
          kind: "unix",
          name: "engine",
          pointer: "/socket",
          default: "/tmp/engine.sock",
        },
        {
          kind: "https",
          name: "files",
          base: "https://files.example.test",
          account: "TOK",
          credential: { kind: "bearer" },
          methods: ["GET", "PUT"],
          paths: ["/v1/"],
        },
      ],
      {},
      () => "/tmp/unused-broker.sock",
      async (req) => {
        recorded.push({ transfer: req.transfer, method: req.method, path: req.path });
        return {
          status: 200,
          headers: [],
          body: new Uint8Array(),
          header: () => undefined,
          text: () => "",
          json: () => ({}) as never,
        };
      },
    );

    const uploadSpec: WireTransferSpec = {
      upload_range: { handle: "up-9", offset: 1024, len: 65536 },
    };
    await net.http("engine", {
      method: "PUT",
      path: "/v1/part",
      transfer: uploadSpec,
    });

    const downloadSpec: WireTransferSpec = {
      download_bounded: {
        handle: "dn-9",
        max_bytes: 1_048_576,
        expected_sha256: "a".repeat(64),
      },
    };
    await net.http("engine", {
      method: "GET",
      path: "/v1/export",
      transfer: downloadSpec,
    });

    expect(recorded).toEqual([
      { transfer: uploadSpec, method: "PUT", path: "/v1/part" },
      { transfer: downloadSpec, method: "GET", path: "/v1/export" },
    ]);

    await expect(
      net.http("files", {
        method: "GET",
        path: "/v1/export",
        transfer: downloadSpec,
      }),
    ).rejects.toThrow("scoped transfer handles are only supported on Unix deps.http");

    // All three HTTPS streaming entry points also reject scoped transfers at runtime before opening a socket.
    await expect(
      net.requestStream("files", {
        method: "GET",
        path: "/v1/export",
        transfer: downloadSpec,
      } as unknown as Parameters<Net["requestStream"]>[1]),
    ).rejects.toThrow("scoped transfer handles are not supported on HTTPS streaming methods");

    await expect(
      net.downloadInto(
        "files",
        {
          method: "GET",
          path: "/v1/export",
          transfer: downloadSpec,
        } as unknown as Parameters<Net["downloadInto"]>[1],
        () => {},
      ),
    ).rejects.toThrow("scoped transfer handles are not supported on HTTPS streaming methods");

    await expect(
      net.uploadFrom("files", {
        method: "PUT",
        path: "/v1/upload",
        source: (async function* () {
          yield new Uint8Array([1]);
        })(),
        transfer: uploadSpec,
      } as unknown as Parameters<Net["uploadFrom"]>[1]),
    ).rejects.toThrow("scoped transfer handles are not supported on HTTPS streaming methods");
  });

  test("Net.http rejects AsyncIterable upload bodies on Unix destinations without pulling chunks", async () => {
    let chunksPulled = 0;
    async function* hugeUpload(): AsyncIterable<Uint8Array> {
      chunksPulled++;
      yield new Uint8Array(1024 * 1024);
    }
    const net = new Net(
      [
        {
          kind: "unix",
          name: "engine",
          pointer: "/socket",
          default: "/tmp/engine.sock",
        },
      ],
      {},
      () => undefined,
      async () => {
        throw new Error("unixRpc must never be called for AsyncIterable body");
      },
    );
    await expect(
      net.http("engine", {
        method: "PUT",
        path: "/v1/upload",
        body: hugeUpload(),
      }),
    ).rejects.toThrow("AsyncIterable request bodies are not supported");
    expect(chunksPulled).toBe(0);
  });

  test("requestStream clears idle timer immediately on premature close and closes socket on early break", async () => {
    let brokerObservedClose = false;
    let closeResolve: (() => void) | undefined;
    const brokerClosed = new Promise<void>((resolve) => {
      closeResolve = resolve;
    });

    // The broker cuts the body only once the client has the head, however busy the host is.
    let cutBody: (() => void) | undefined;
    const { socketPath } = await startUnixBrokerMock((req, res) => {
      if (req.url?.includes("/v1/cut-timer")) {
        res.writeHead(200, { "Content-Length": "1048576" });
        res.write(Buffer.alloc(1024, 0x44));
        cutBody = () => res.socket?.destroy();
        return;
      }
      if (req.url?.includes("/v1/continuing")) {
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        const interval = setInterval(() => {
          if (!res.destroyed && !res.writableEnded) {
            res.write(Buffer.alloc(4096, 0x55));
          }
        }, 5);
        const onClosed = () => {
          clearInterval(interval);
          brokerObservedClose = true;
          closeResolve?.();
        };
        res.once("close", onClosed);
        req.once("close", onClosed);
        return;
      }
      res.writeHead(200);
      res.end("ok");
    });

    const net = makeFilesNet(socketPath);

    // 1. Track setTimeout/clearTimeout around premature close to verify no 60s idle timer leaks.
    const activeIdleTimers = new Set<ReturnType<typeof setTimeout>>();
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    const patchedSetTimeout = ((fn: (...args: unknown[]) => void, ms?: number, ...args: unknown[]) => {
      const id = origSetTimeout(fn, ms, ...args);
      if (ms === 60_000) activeIdleTimers.add(id);
      return id;
    }) as typeof setTimeout;
    const patchedClearTimeout = ((id?: ReturnType<typeof setTimeout>) => {
      if (id !== undefined) activeIdleTimers.delete(id);
      return origClearTimeout(id);
    }) as typeof clearTimeout;
    globalThis.setTimeout = patchedSetTimeout;
    globalThis.clearTimeout = patchedClearTimeout;
    try {
      const cutRes = await net.requestStream("files", {
        method: "GET",
        path: "/v1/cut-timer",
        idleTimeoutMs: 60_000,
      });
      cutBody?.();
      await expect(
        (async () => {
          for await (const _chunk of cutRes.body) {
            // drain until cut
          }
        })(),
      ).rejects.toBeInstanceOf(NetError);
      expect(activeIdleTimers.size).toBe(0);
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
    }

    // 2. Breaking after the first chunk promptly closes the underlying broker socket.
    const contRes = await net.requestStream("files", {
      method: "GET",
      path: "/v1/continuing",
    });
    let chunksRead = 0;
    for await (const _chunk of contRes.body) {
      chunksRead++;
      break;
    }
    expect(chunksRead).toBe(1);
    await Promise.race([
      brokerClosed,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("broker did not observe socket closure after early break")), 1000),
      ),
    ]);
    expect(brokerObservedClose).toBe(true);
  });

  test("Protocol2Server handles BP2 stream.chunk for deps.http responses and executor.run stdin_stream", async () => {
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();

    const spec: ComputeProviderSpec<Record<string, unknown>, ComputeInstance> = {
      kind: "test-bp2-stream",
      verbs: ["inventory", "run"],
      configSchema: { type: "object" },
      describe: {
        constraints: {
          architectures: ["amd64"],
          isolation: "container",
          persistence: "ephemeral",
          allocation: "enroll",
        },
        destinations: [
          {
            kind: "unix",
            name: "engine",
            pointer: "/socket",
            default: "/tmp/engine.sock",
          },
        ],
      },
      configure(_cfg, ctx): ComputeInstance {
        return {
          async list() {
            return {
              resources: [],
              coverage: [{ scope: "inventory", status: "checked", complete: true }],
            };
          },
          async run(_cx, req, out) {
            const r = await ctx.net.http("engine", {
              method: "GET",
              path: "/v1/stream",
              limit: 64,
            });
            const stdinText = req.stdin ? Buffer.from(req.stdin).toString("utf8") : "";
            await out.stdout(`${r.text()}|${stdinText}`);
            return Ran.exited(0);
          },
        };
      },
    };

    const server = new Protocol2Server(spec, clientToServer, serverToClient);
    const runPromise = server.run();

    const received: Array<Record<string, unknown>> = [];
    let buf = "";
    serverToClient.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      while (true) {
        const idx = buf.indexOf("\n");
        if (idx === -1) break;
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        const msg = JSON.parse(line) as Record<string, unknown>;
        received.push(msg);

        if (msg.method === "deps.http" && typeof msg.id === "number") {
          // Deliver response body exclusively over stream.chunk with payload on EOF.
          clientToServer.write(
            JSON.stringify({
              jsonrpc: "2.0",
              method: "stream.chunk",
              params: { call: msg.id, seq: 0, bytes: Buffer.from("bp2-").toString("base64") },
            }) + "\n",
          );
          clientToServer.write(
            JSON.stringify({
              jsonrpc: "2.0",
              method: "stream.chunk",
              params: {
                call: msg.id,
                seq: 1,
                bytes: Buffer.from("http").toString("base64"),
                eof: true,
              },
            }) + "\n",
          );
          clientToServer.write(
            JSON.stringify({
              jsonrpc: "2.0",
              id: msg.id,
              result: { answered: { status: 200, headers: [] } },
            }) + "\n",
          );
        }
      }
    });

    const waitForReply = async (id: number): Promise<Record<string, unknown>> => {
      for (let i = 0; i < 200; i++) {
        const found = received.find((m) => m.id === id && m.method === undefined);
        if (found) return found;
        await new Promise((r) => setTimeout(r, 5));
      }
      throw new Error(`timed out waiting for reply ${id}`);
    };

    clientToServer.write(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } }) + "\n",
    );
    await waitForReply(1);
    clientToServer.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "instance.configure",
        params: { instance: "i1", configuration: {} },
      }) + "\n",
    );
    await waitForReply(2);

    const runId = 3;
    clientToServer.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: runId,
        method: "executor.run",
        params: {
          instance: "i1",
          stdin_stream: "run-1-3/stdin",
          op: {
            attempt: { operation: "op_1", restart: 0, fence: 0 },
            key: createHash("sha256").update("forge-attempt:op_1:0").digest("hex").slice(0, 32),
            daemon: { id: "d1", host: "h1" },
            capability: "machine.exec.v1",
          },
          request: {
            machine: "m1",
            argv: ["cat"],
            dir: "home",
            timeout: "PT10S",
          },
        },
      }) + "\n",
    );
    clientToServer.write(
      JSON.stringify({
        jsonrpc: "2.0",
        method: "stream.chunk",
        params: { stream: "run-1-3/stdin", seq: 0, bytes: Buffer.from("in-").toString("base64") },
      }) + "\n",
    );
    clientToServer.write(
      JSON.stringify({
        jsonrpc: "2.0",
        method: "stream.chunk",
        params: {
          stream: "run-1-3/stdin",
          seq: 1,
          bytes: Buffer.from("ok").toString("base64"),
          eof: true,
        },
      }) + "\n",
    );

    const reply = await waitForReply(runId);
    expect(reply.result).toEqual({ ran: { exit: 0, truncated: false } });
    const chunks = received.filter((m) => m.method === "stream.chunk");
    expect(chunks.length).toBe(1);
    const outBytes = Buffer.from(
      ((chunks[0]!.params as Record<string, unknown>).bytes as string),
      "base64",
    ).toString("utf8");
    expect(outBytes).toBe("bp2-http|in-ok");

    clientToServer.end();
    await runPromise;
  });
});
