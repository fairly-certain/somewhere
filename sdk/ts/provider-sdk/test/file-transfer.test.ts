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
  SW_PROVIDER_RATE_LIMITED,
  TransferReply,
  uploadToEndpoint,
  type ComputeInstance,
  type ComputeProviderSpec,
  type EffectContext,
  type FileTransfer,
  type FileTransferReply,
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

    const remoteStore = new Map<string, { bytes: Buffer; mode: number }>();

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
      async uploadFrom(_dest: string, opts: { path: string; source: AsyncIterable<Uint8Array> }) {
        const parts: Buffer[] = [];
        for await (const chunk of opts.source) {
          parts.push(Buffer.from(chunk));
        }
        const buf = Buffer.concat(parts);
        uploadedBodies.push(new Uint8Array(buf));
        const rel = opts.path.replace(/^\/files\//, "");
        // Simulate a cloud upload endpoint that always stores files as 0o644!
        remoteStore.set(rel, { bytes: buf, mode: 0o644 });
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

    let allowChmod = true;
    const fallback: FileTransfer = {
      capabilities: () => ({
        read_range: true,
        write_range: true,
        immutable_read: false,
        source_digest: true,
        staging: true,
        atomic_file_replace: false,
        atomic_tree_swap: false,
        conditional_commit: false,
        durable_resume: false,
        guest_companion: false,
        binary_stream: false,
        sparse_extents: false,
        max_request_bytes: 524288,
        max_response_bytes: 524288,
        max_parallel: 2,
        network_scope: "existing_control_only",
      }),
      async statFile(_cx, req) {
        const entry = remoteStore.get(req.path);
        if (!entry) return TransferReply.ok({ exists: false, size: 0 });
        return TransferReply.ok({
          exists: true,
          kind: "regular",
          size: entry.bytes.byteLength,
          sha256: sha256HexBytes(entry.bytes),
          mode: entry.mode,
        });
      },
      async chmodFile(_cx, _machine, cleanPath, mode) {
        const entry = remoteStore.get(cleanPath);
        if (entry && allowChmod) entry.mode = mode;
        return TransferReply.ok(undefined);
      },
      async downloadRange() {
        throw new Error("unused");
      },
      async stageWriteRange() {
        throw new Error("unused");
      },
      async commitStagedFile() {
        throw new Error("unused");
      },
      async abortStagedFile() {
        return TransferReply.ok(undefined);
      },
    };

    const { mkdtempSync, readdirSync, rmSync, unlinkSync } = await import("node:fs");
    const { join } = await import("node:path");
    const { tmpdir } = await import("node:os");
    const stageDir = mkdtempSync(join(tmpdir(), "sw-ts-m5-test-"));

    let failResolve = false;
    const ft = createBrokerStreamFileTransfer({
      provider: "testcloud",
      net: fakeNet,
      fallback,
      clock: { now: () => new Date() },
      maxStagedBytes: 64,
      stageDir,
      resolveEndpoint: async (_cx, _machine, cleanPath) => {
        if (failResolve) throw new Error("injected resolveEndpoint failure");
        return TransferReply.ok({
          destination: "cloud-files",
          generation: currentGen,
          downloadPath: `/files/${cleanPath}`,
          uploadPath: `/files/${cleanPath}`,
          uploadMethod: "PUT",
        });
      },
    });

    try {
      const cx = fakeEffectCx();
      const dl = await ft.downloadRange(cx, { machine: "m1", path: "out.bin", offset: 0, length: 1024 });
      expect(dl.kind).toBe("ok");
      if (dl.kind === "ok") {
        expect(Buffer.from(dl.value.data)).toEqual(remoteFile);
        expect(dl.value.chunk_sha256).toBe(sha256HexBytes(remoteFile));
      }

      // H8: Upload executable with mode 0o755 — endpoint stores 0o644, chmodFile fixes it to 0o755, verified!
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
        mode: 0o755,
      });
      expect(committed.kind).toBe("ok");
      if (committed.kind === "ok") expect(committed.value.mode).toBe(0o755);
      expect(remoteStore.get("a.bin")?.mode).toBe(0o755);
      expect(uploadedBodies.length).toBe(1);
      expect(Buffer.from(uploadedBodies[0]!)).toEqual(full);
      expect(readdirSync(stageDir).length).toBe(0);

      // H8: When endpoint stays 0o644 (chmod fails to apply), commit MUST refuse rather than lie.
      allowChmod = false;
      await ft.stageWriteRange(cx, { machine: "m1", stage_id: "s_mode", path: "m.bin", offset: 0, data: part1 });
      await expect(
        ft.commitStagedFile(cx, {
          machine: "m1",
          stage_id: "s_mode",
          path: "m.bin",
          expected_size: part1.byteLength,
          expected_sha256: sha256HexBytes(part1),
          mode: 0o755,
        }),
      ).rejects.toThrow(/mode/);
      expect(readdirSync(stageDir).length).toBe(0);
      allowChmod = true;

      // H8: HTTP 200 with corrupted stored bytes MUST be caught by remote verification.
      const corruptNet = {
        ...fakeNet,
        async uploadFrom(_dest: string, opts: { path: string; source: AsyncIterable<Uint8Array> }) {
          for await (const _ of opts.source) {
            // drain
          }
          remoteStore.set(opts.path.replace(/^\/files\//, ""), { bytes: Buffer.from("CORRUPTED"), mode: 0o644 });
          return { status: 200, headers: [], body: new Uint8Array(), header: () => undefined, text: () => "", json: () => ({}) };
        },
      } as unknown as Net;
      const ftCorrupt = createBrokerStreamFileTransfer({
        provider: "testcloud",
        net: corruptNet,
        fallback,
        clock: { now: () => new Date() },
        stageDir,
        resolveEndpoint: async (_cx, _machine, cleanPath) =>
          TransferReply.ok({
            destination: "cloud-files",
            generation: currentGen,
            downloadPath: `/files/${cleanPath}`,
            uploadPath: `/files/${cleanPath}`,
            uploadMethod: "PUT",
          }),
      });
      await ftCorrupt.stageWriteRange(cx, { machine: "m1", stage_id: "sc", path: "c.bin", offset: 0, data: part1 });
      await expect(
        ftCorrupt.commitStagedFile(cx, {
          machine: "m1",
          stage_id: "sc",
          path: "c.bin",
          expected_size: part1.byteLength,
          expected_sha256: sha256HexBytes(part1),
          mode: 0o644,
        }),
      ).rejects.toThrow(/verification failed/);
      expect(readdirSync(stageDir).length).toBe(0);

      // M5: Endpoint resolution failure during commit cleans up stage file & byte accounting!
      await ft.stageWriteRange(cx, { machine: "m1", stage_id: "s_res", path: "r.bin", offset: 0, data: Buffer.alloc(60) });
      failResolve = true;
      await expect(
        ft.commitStagedFile(cx, {
          machine: "m1",
          stage_id: "s_res",
          path: "r.bin",
          expected_size: 60,
          expected_sha256: sha256HexBytes(Buffer.alloc(60)),
          mode: 0o644,
        }),
      ).rejects.toThrow(/resolveEndpoint/);
      failResolve = false;
      expect(readdirSync(stageDir).length).toBe(0);

      // M5: Staged file missing/read failure during commit cleans up stage map & accounting (no budget drift!)
      await ft.stageWriteRange(cx, { machine: "m1", stage_id: "s_rd", path: "rd.bin", offset: 0, data: Buffer.alloc(60) });
      for (const f of readdirSync(stageDir)) unlinkSync(join(stageDir, f));
      await expect(
        ft.commitStagedFile(cx, {
          machine: "m1",
          stage_id: "s_rd",
          path: "rd.bin",
          expected_size: 60,
          expected_sha256: sha256HexBytes(Buffer.alloc(60)),
          mode: 0o644,
        }),
      ).rejects.toThrow();
      // Full 60-byte budget must still be available (proving zero accounting drift!)
      await ft.stageWriteRange(cx, { machine: "m1", stage_id: "s_budget", path: "ok.bin", offset: 0, data: Buffer.alloc(60) });
      await ft.abortStagedFile(cx, { machine: "m1", stage_id: "s_budget", path: "ok.bin" });
      expect(readdirSync(stageDir).length).toBe(0);

      // M5: Invalid digest or invalid mode on commit cleans up stage file & byte accounting!
      await ft.stageWriteRange(cx, { machine: "m1", stage_id: "s_bad_sha", path: "badsha.bin", offset: 0, data: Buffer.alloc(60) });
      await expect(
        ft.commitStagedFile(cx, {
          machine: "m1",
          stage_id: "s_bad_sha",
          path: "badsha.bin",
          expected_size: 60,
          expected_sha256: "not-a-valid-sha256",
          mode: 0o644,
        }),
      ).rejects.toThrow();
      expect(readdirSync(stageDir).length).toBe(0);

      await ft.stageWriteRange(cx, { machine: "m1", stage_id: "s_bad_mode", path: "badmode.bin", offset: 0, data: Buffer.alloc(60) });
      await expect(
        ft.commitStagedFile(cx, {
          machine: "m1",
          stage_id: "s_bad_mode",
          path: "badmode.bin",
          expected_size: 60,
          expected_sha256: sha256HexBytes(Buffer.alloc(60)),
          mode: 0o4755,
        }),
      ).rejects.toThrow();
      expect(readdirSync(stageDir).length).toBe(0);

      // Full 60-byte budget remains available after both validation failures!
      await ft.stageWriteRange(cx, { machine: "m1", stage_id: "s_budget2", path: "ok2.bin", offset: 0, data: Buffer.alloc(60) });
      await ft.abortStagedFile(cx, { machine: "m1", stage_id: "s_budget2", path: "ok2.bin" });
      expect(readdirSync(stageDir).length).toBe(0);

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
      expect(readdirSync(stageDir).length).toBe(0);
    } finally {
      rmSync(stageDir, { recursive: true, force: true });
    }
  });

  test("uploadToEndpoint maps HTTP 429, 404, 401, and other non-2xx to specific Refusal reasons", async () => {
    const makeNet = (status: number, headers: Array<[string, string]> = []) =>
      ({
        async http() {
          return {
            status,
            headers,
            body: new Uint8Array(),
            text: () => "",
            json: () => ({}),
            header: (name: string) => headers.find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1],
          };
        },
      }) as unknown as Net;
    const ep = { destination: "dst", uploadPath: "/upload" };
    const bytes = new Uint8Array([1, 2, 3]);

    // 429 preserves Retry-After via header() and headers array.
    let err429: unknown;
    try {
      await uploadToEndpoint(makeNet(429, [["Retry-After", "19"]]), "daytona", ep, "/tmp/in", bytes);
    } catch (e) {
      err429 = e;
    }
    expect(err429).toBeInstanceOf(Refusal);
    expect((err429 as Refusal).reason).toBe(SW_PROVIDER_RATE_LIMITED);
    expect((err429 as Refusal).message).toContain("19");
    expect((err429 as Refusal).upstream?.quotaHeaders?.["retry-after"]).toBe("19");

    // 429 without Retry-After still produces SW_PROVIDER_RATE_LIMITED.
    await expect(uploadToEndpoint(makeNet(429), "daytona", ep, "/tmp/in", bytes)).rejects.toMatchObject({
      reason: SW_PROVIDER_RATE_LIMITED,
    });

    // 429 when Retry-After is only present in headers array (header() returns undefined).
    const arrayOnlyNet = {
      async http() {
        return {
          status: 429,
          headers: [["Retry-After", "7"]],
          body: new Uint8Array(),
          text: () => "",
          json: () => ({}),
          header: () => undefined,
        };
      },
    } as unknown as Net;
    await expect(uploadToEndpoint(arrayOnlyNet, "daytona", ep, "/tmp/in", bytes)).rejects.toMatchObject({
      reason: SW_PROVIDER_RATE_LIMITED,
      message: expect.stringContaining("7"),
      upstream: { status: 429, quotaHeaders: { "retry-after": "7" } },
    });

    // 404 stays SW_PROVIDER_FAILED so stageStdinVerified can fall back if the upload route is absent.
    await expect(uploadToEndpoint(makeNet(404), "daytona", ep, "/tmp/in", bytes)).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_FAILED,
    });
    await expect(uploadToEndpoint(makeNet(401), "daytona", ep, "/tmp/in", bytes)).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
    });
    await expect(uploadToEndpoint(makeNet(503), "daytona", ep, "/tmp/in", bytes)).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_FAILED,
    });
  });

  test("createExecFallbackFileTransfer uses resolveGeneration when provided and defaults to instance.list", async () => {
    const payload = Buffer.from("hello world");
    const sha = sha256HexBytes(payload);
    let listCalls = 0;
    let runCalls = 0;
    let resolveCalls = 0;
    let resolveReply: FileTransferReply<string> = TransferReply.ok("sb-1:7");

    const makeInstance = (): Pick<ComputeInstance, "list" | "run"> => ({
      async list() {
        listCalls++;
        return {
          resources: [
            {
              id: "sb-1",
              name: "vm-1",
              generation: 7,
              state: State.running(),
              platform: { os: "linux", arch: "amd64" },
              memory_mib: 1024,
              actions: ["start", "stop"],
            },
          ],
          coverage: [],
        };
      },
      async run(_cx, req, writer) {
        runCalls++;
        const script = req.argv[2] ?? "";
        if (script.includes("hashlib.sha256()") && script.includes('"kind": "regular"')) {
          await writer.stdout(JSON.stringify({ exists: true, kind: "regular", size: payload.byteLength, sha256: sha, mode: 0o644 }));
        } else if (script.includes("chunk_sha256") && script.includes('"eof"')) {
          await writer.stdout(
            JSON.stringify({
              data: payload.toString("base64"),
              offset: 0,
              total_size: payload.byteLength,
              eof: true,
              chunk_sha256: sha,
            }),
          );
        } else if (script.includes("bytes_written")) {
          await writer.stdout(JSON.stringify({ bytes_written: payload.byteLength, chunk_sha256: sha }));
        } else if (script.includes("os.replace")) {
          await writer.stdout(JSON.stringify({ size: payload.byteLength, sha256: sha, mode: 0o644 }));
        }
        return { kind: "exited", status: 0 };
      },
    });

    const cx = fakeEffectCx();
    const cachedFt = createExecFallbackFileTransfer({
      instance: makeInstance(),
      instanceId: "inst-1",
      clock: { now: () => new Date() },
      resolveGeneration: async (_signal, machine) => {
        expect(machine).toBe("vm-1");
        resolveCalls++;
        return resolveReply;
      },
    });

    const st = await cachedFt.statFile(cx, { machine: "vm-1", path: "data.bin" });
    expect(st.kind).toBe("ok");
    const dl = await cachedFt.downloadRange(cx, { machine: "vm-1", path: "data.bin", offset: 0, length: 64 });
    expect(dl.kind).toBe("ok");
    const sw = await cachedFt.stageWriteRange(cx, {
      machine: "vm-1",
      stage_id: "st1",
      path: "data.bin",
      offset: 0,
      data: payload,
    });
    expect(sw.kind).toBe("ok");
    const cm = await cachedFt.commitStagedFile(cx, {
      machine: "vm-1",
      stage_id: "st1",
      path: "data.bin",
      expected_size: payload.byteLength,
      expected_sha256: sha,
      mode: 0o644,
    });
    expect(cm.kind).toBe("ok");
    const ab = await cachedFt.abortStagedFile(cx, { machine: "vm-1", stage_id: "st1", path: "data.bin" });
    expect(ab.kind).toBe("ok");
    const ch = await cachedFt.chmodFile!(cx, "vm-1", "data.bin", 0o644);
    expect(ch.kind).toBe("ok");

    expect(listCalls).toBe(0);
    expect(resolveCalls).toBe(6);
    expect(runCalls).toBe(6);

    // Propagates not_running from resolveGeneration without calling instance.run.
    resolveReply = TransferReply.notRunning(State.stopped());
    const stopped = await cachedFt.statFile(cx, { machine: "vm-1", path: "data.bin" });
    expect(stopped).toEqual({ kind: "not_running", state: State.stopped() });
    expect(runCalls).toBe(6);

    // Default behavior when resolveGeneration is omitted still calls instance.list.
    const defaultFt = createExecFallbackFileTransfer({
      instance: makeInstance(),
      instanceId: "inst-1",
      clock: { now: () => new Date() },
    });
    await defaultFt.statFile(cx, { machine: "vm-1", path: "data.bin" });
    expect(listCalls).toBe(1);
  });
});
