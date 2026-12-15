import { describe, expect, test } from "bun:test";
import { PassThrough } from "node:stream";
import {
  buildManifest,
  createBrokerStreamFileTransfer,
  createExecFallbackFileTransfer,
  deriveAttemptKey,
  MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES,
  Protocol2Server,
  Reason,
  Refusal,
  sha256HexBytes,
  State,
  TransferReply,
  type ComputeInstance,
  type ComputeProviderSpec,
  type EffectContext,
  type FileTransfer,
  type Net,
  type StreamHttpResponse,
} from "../src/index.ts";

function fakeOp(operation = "op_01TEST00000000000000000001", restart = 0): Record<string, unknown> {
  return {
    attempt: { operation, restart, fence: 1 },
    key: deriveAttemptKey(operation, restart),
    daemon: { id: "dmn_test" },
    capability: "machine.transfer.v1",
  };
}

function fakeEffectCx(): EffectContext {
  const op = "op_01TEST00000000000000000002";
  return {
    attempt: { operation: op, restart: 0, fence: 1 },
    key: deriveAttemptKey(op, 0),
    daemon: { id: "dmn_test" },
    capability: "machine.transfer.v1",
    signal: new AbortController().signal,
  };
}

describe("Provider SDK FileTransfer Protocol 2", () => {
  test("manifest emits provider.file_transfer and Protocol2Server serves transfer.* RPCs", async () => {
    const store = new Map<string, Uint8Array>();
    const staged = new Map<string, Uint8Array>();

    const transfer: FileTransfer = {
      capabilities: () => ({
        read_range: true,
        write_range: true,
        immutable_read: false,
        source_digest: true,
        staging: true,
        atomic_file_replace: true,
        atomic_tree_swap: false,
        conditional_commit: false,
        durable_resume: false,
        guest_companion: false,
        binary_stream: true,
        sparse_extents: false,
        max_request_bytes: MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES,
        max_response_bytes: MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES,
        max_parallel: 4,
        network_scope: "existing_control_only",
      }),
      async statFile(_cx, req) {
        if (req.machine === "stopped-vm") return TransferReply.notRunning(State.stopped());
        const data = store.get(req.path);
        if (!data) return TransferReply.ok({ exists: false, size: 0 });
        return TransferReply.ok({
          exists: true,
          kind: "regular",
          size: data.byteLength,
          sha256: sha256HexBytes(data),
          mode: 0o640,
        });
      },
      async downloadRange(_cx, req) {
        const data = store.get(req.path) ?? new Uint8Array();
        const slice = data.subarray(req.offset, req.offset + req.length);
        return TransferReply.ok({
          data: slice,
          offset: req.offset,
          total_size: data.byteLength,
          eof: req.offset + slice.byteLength >= data.byteLength,
          chunk_sha256: sha256HexBytes(slice),
        });
      },
      async stageWriteRange(_cx, req) {
        const prev = staged.get(req.stage_id) ?? new Uint8Array();
        const combined = Buffer.concat([Buffer.from(prev), Buffer.from(req.data)]);
        staged.set(req.stage_id, new Uint8Array(combined));
        return TransferReply.ok({
          bytes_written: req.data.byteLength,
          chunk_sha256: sha256HexBytes(req.data),
        });
      },
      async commitStagedFile(_cx, req) {
        const data = staged.get(req.stage_id) ?? new Uint8Array();
        staged.delete(req.stage_id);
        store.set(req.path, data);
        return TransferReply.ok({
          size: data.byteLength,
          sha256: sha256HexBytes(data),
          mode: req.mode,
        });
      },
      async abortStagedFile(_cx, req) {
        staged.delete(req.stage_id);
        return TransferReply.ok(undefined);
      },
    };

    const spec: ComputeProviderSpec<Record<string, unknown>, ComputeInstance> = {
      kind: "test-ft",
      verbs: ["inventory", "run"],
      configSchema: { type: "object", additionalProperties: false, properties: {} },
      describe: {
        constraints: { architectures: ["amd64"], isolation: "vm", persistence: "persistent", allocation: "allocate" },
        fileTransfer: true,
      },
      configure() {
        return {
          fileTransfer: transfer,
          async list() {
            return { resources: [], coverage: [] };
          },
        };
      },
    };

    const generated = buildManifest(spec);
    expect((generated.manifest.provider as Record<string, unknown>).file_transfer).toBe(true);

    const reqIn = new PassThrough();
    const resOut = new PassThrough();
    const server = new Protocol2Server(spec, reqIn, resOut);
    const runPromise = server.run();

    const responses: Array<Record<string, unknown>> = [];
    let buf = "";
    resOut.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      while (true) {
        const idx = buf.indexOf("\n");
        if (idx === -1) break;
        responses.push(JSON.parse(buf.slice(0, idx)) as Record<string, unknown>);
        buf = buf.slice(idx + 1);
      }
    });

    const call = async (id: number, method: string, params: Record<string, unknown>) => {
      reqIn.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      while (!responses.some((r) => r.id === id)) {
        await new Promise((r) => setTimeout(r, 2));
      }
      return responses.find((r) => r.id === id)!;
    };

    const hello = await call(1, "hello", { protocol: { min: 2, max: 2 } });
    expect((hello.result as Record<string, unknown>).protocol).toBe(2);

    const cfg = await call(2, "instance.configure", { instance: "t1", configuration: {} });
    const cfgRes = cfg.result as Record<string, unknown>;
    expect((cfgRes.file_transfer as Record<string, unknown>).binary_stream).toBe(true);

    const payload = Buffer.from([0, 1, 2, 255, 65, 66, 67]);
    const sha = sha256HexBytes(payload);

    const stageRes = await call(3, "transfer.stage_write_range", {
      instance: "t1",
      op: fakeOp(),
      request: {
        machine: "vm-1",
        stage_id: "st_1",
        path: "bin/app",
        offset: 0,
        data: payload.toString("base64"),
      },
    });
    expect(((stageRes.result as Record<string, unknown>).Ok as Record<string, unknown>).bytes_written).toBe(
      payload.byteLength,
    );

    const commitRes = await call(4, "transfer.commit_staged", {
      instance: "t1",
      op: fakeOp(),
      request: {
        machine: "vm-1",
        stage_id: "st_1",
        path: "bin/app",
        expected_size: payload.byteLength,
        expected_sha256: sha,
        mode: 0o640,
      },
    });
    expect(((commitRes.result as Record<string, unknown>).Ok as Record<string, unknown>).sha256).toBe(sha);

    const dlRes = await call(5, "transfer.download_range", {
      instance: "t1",
      op: fakeOp(),
      request: { machine: "vm-1", path: "bin/app", offset: 0, length: 64 },
    });
    const dlOk = (dlRes.result as Record<string, unknown>).Ok as Record<string, unknown>;
    expect(Buffer.from(dlOk.data as string, "base64")).toEqual(payload);
    expect(dlOk.eof).toBe(true);

    const notRunning = await call(6, "transfer.stat", {
      instance: "t1",
      op: fakeOp(),
      request: { machine: "stopped-vm", path: "bin/app" },
    });
    expect((notRunning.result as Record<string, unknown>).NotRunning).toBe("stopped");

    const abortRes = await call(7, "transfer.abort_staged", {
      instance: "t1",
      op: fakeOp(),
      request: { machine: "vm-1", stage_id: "st_none", path: "bin/app" },
    });
    expect((abortRes.result as Record<string, unknown>).Ok).toBeNull();

    reqIn.end();
    await runPromise;
  });

  test("createBrokerStreamFileTransfer verifies binary upload, download, and generation binding", async () => {
    const uploadedBodies: Uint8Array[] = [];
    let currentGen = "sb-1:1";
    const remoteFile = Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x00, 0x42]);

    const fakeNet = {
      async requestStream(_dest: string, _opts: unknown): Promise<StreamHttpResponse> {
        async function* gen() {
          yield new Uint8Array(remoteFile.subarray(0, 3));
          yield new Uint8Array(remoteFile.subarray(3));
        }
        return {
          status: 200,
          headers: [],
          body: gen(),
          header: () => undefined,
          bytesRead: () => remoteFile.byteLength,
          abort() {},
        };
      },
      async uploadFrom(_dest: string, opts: { source: AsyncIterable<Uint8Array> }) {
        const parts: Buffer[] = [];
        for await (const chunk of opts.source) {
          parts.push(Buffer.from(chunk));
        }
        uploadedBodies.push(new Uint8Array(Buffer.concat(parts)));
        return {
          status: 200,
          headers: [],
          body: new Uint8Array(),
          header: () => undefined,
          text: () => "",
          json: () => ({}),
        };
      },
    } as unknown as Net;

    const fallback = createExecFallbackFileTransfer({
      instance: {
        async list() {
          return { resources: [], coverage: [] };
        },
      },
      instanceId: "inst-1",
      clock: { now: () => new Date() },
    });

    const ft = createBrokerStreamFileTransfer({
      provider: "testcloud",
      net: fakeNet,
      fallback,
      clock: { now: () => new Date() },
      resolveEndpoint: async (_cx, _machine, cleanPath) =>
        TransferReply.ok({
          destination: "cloud-files",
          generation: currentGen,
          downloadPath: `/files/${cleanPath}`,
          uploadPath: `/files/${cleanPath}`,
          uploadMethod: "PUT",
        }),
    });

    const cx = fakeEffectCx();
    const dl = await ft.downloadRange(cx, { machine: "m1", path: "out.bin", offset: 0, length: 1024 });
    expect(dl.kind).toBe("ok");
    if (dl.kind === "ok") {
      expect(Buffer.from(dl.value.data)).toEqual(remoteFile);
      expect(dl.value.chunk_sha256).toBe(sha256HexBytes(remoteFile));
    }

    const part1 = Buffer.from("hello ");
    const part2 = Buffer.from("streamed world");
    const full = Buffer.concat([part1, part2]);
    await ft.stageWriteRange(cx, { machine: "m1", stage_id: "s1", path: "a.bin", offset: 0, data: part1 });
    await ft.stageWriteRange(cx, {
      machine: "m1",
      stage_id: "s1",
      path: "a.bin",
      offset: part1.byteLength,
      data: part2,
    });
    const committed = await ft.commitStagedFile(cx, {
      machine: "m1",
      stage_id: "s1",
      path: "a.bin",
      expected_size: full.byteLength,
      expected_sha256: sha256HexBytes(full),
      mode: 0o644,
    });
    expect(committed.kind).toBe("ok");
    expect(uploadedBodies.length).toBe(1);
    expect(Buffer.from(uploadedBodies[0]!)).toEqual(full);

    // Generation change between stage and commit refuses cleanly
    await ft.stageWriteRange(cx, { machine: "m1", stage_id: "s2", path: "b.bin", offset: 0, data: part1 });
    currentGen = "sb-1:2";
    try {
      await ft.commitStagedFile(cx, {
        machine: "m1",
        stage_id: "s2",
        path: "b.bin",
        expected_size: part1.byteLength,
        expected_sha256: sha256HexBytes(part1),
        mode: 0o644,
      });
      throw new Error("expected generation change refusal");
    } catch (err) {
      expect(err).toBeInstanceOf(Refusal);
      expect((err as Refusal).reason).toBe(Reason.SW_TRANSFER_GENERATION_CHANGED);
    }
  });
});
