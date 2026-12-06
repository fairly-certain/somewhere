import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  Reason,
  Refusal,
  SW_PROVIDER_RATE_LIMITED,
  type HttpResponse,
  type Net,
  type RunOutputWriter,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  createBlaxelProvider,
  DEFAULT_BLAXEL_API_BASE,
  DEFAULT_BLAXEL_RUN_BASE,
  DEST_BLAXEL_API,
  DEST_BLAXEL_RUN,
  INLINE_STDIN_MAX_BYTES,
  resolveBlaxelEndpoints,
} from "../src/provider.ts";
import { startMockBlaxel, type RunningMockBlaxel } from "./mock-blaxel.ts";

function makeBlaxelNet(mock: RunningMockBlaxel, overrideToken?: string): Net {
  return {
    async http(
      dest: string,
      req: { method: string; path: string; json?: unknown; headers?: Record<string, string>; signal?: AbortSignal },
    ): Promise<HttpResponse> {
      const base = dest === DEST_BLAXEL_API ? mock.apiBase : mock.runBase;
      const resp = await fetch(`${base}${req.path}`, {
        method: req.method,
        headers: {
          Authorization: `Bearer ${overrideToken ?? mock.token}`,
          ...(req.json !== undefined ? { "Content-Type": "application/json" } : {}),
          ...(req.headers ?? {}),
        },
        body: req.json !== undefined ? JSON.stringify(req.json) : undefined,
        signal: req.signal,
        tls: { rejectUnauthorized: false },
      } as RequestInit);
      const buf = new Uint8Array(await resp.arrayBuffer());
      const hdrs: Array<[string, string]> = [];
      resp.headers.forEach((v, k) => hdrs.push([k, v]));
      return {
        status: resp.status,
        headers: hdrs,
        body: buf,
        text: () => Buffer.from(buf).toString("utf8"),
        json: <T>() => JSON.parse(Buffer.from(buf).toString("utf8")) as T,
        header: (name: string) => resp.headers.get(name) ?? undefined,
      };
    },
  } as unknown as Net;
}

function makeCx(key: string) {
  return {
    attempt: { operation: key, restart: 0, fence: 1 },
    key,
    daemon: { id: "daemon-1" },
    capability: "test",
    signal: new AbortController().signal,
    metadata: {},
  };
}

function makeReadCx(instance = "blaxel-test") {
  return {
    instance,
    clock: { now: () => new Date("2026-12-06T00:00:00Z"), isManual: () => true },
    signal: new AbortController().signal,
  };
}

function collectOutput(): { writer: RunOutputWriter; stdout: () => string; stderr: () => string } {
  const outChunks: Buffer[] = [];
  const errChunks: Buffer[] = [];
  return {
    writer: {
      stdout: async (chunk) => {
        outChunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
      },
      stderr: async (chunk) => {
        errChunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
      },
      truncated: () => {},
    },
    stdout: () => Buffer.concat(outChunks).toString("utf8"),
    stderr: () => Buffer.concat(errChunks).toString("utf8"),
  };
}

describe("provider-blaxel manifest, endpoints, and full lifecycle", () => {
  test("declares blaxel-api and blaxel-run bearer destinations, all 8 verbs, and env overrides", () => {
    const app = createBlaxelProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-blaxel");
    const provider = manifest.provider as Record<string, unknown>;
    expect(provider.kind).toBe("blaxel");
    expect(provider.verbs).toEqual([
      "inventory",
      "allocate",
      "start",
      "stop",
      "run",
      "capture",
      "restore",
      "delete",
    ]);
    expect(provider.ready).toEqual(["api"]);
    expect(manifest.destinations).toEqual([
      { name: DEST_BLAXEL_API, base: DEFAULT_BLAXEL_API_BASE, account: "BL_API_KEY", credential: "bearer" },
      { name: DEST_BLAXEL_RUN, base: DEFAULT_BLAXEL_RUN_BASE, account: "BL_API_KEY", credential: "bearer" },
    ]);

    const overridden = resolveBlaxelEndpoints(undefined, {
      SW_BLAXEL_API_BASE: "https://api.custom.blaxel.ai/v0/",
      SW_BLAXEL_RUN_BASE: "https://run.custom.blaxel.ai/",
    });
    expect(overridden).toEqual({
      apiBase: "https://api.custom.blaxel.ai/v0",
      runBase: "https://run.custom.blaxel.ai",
    });
  });

  test("allocate -> run (UTF-8, binary, staged >32KiB stdin, under_home) -> stop -> start -> capture -> restore (in_place & new) -> retire -> delete", async () => {
    const dir = mkdtempSync(join(tmpdir(), "blaxel-unit-"));
    const mock = await startMockBlaxel(dir, 0, { workspace: "acme" });
    try {
      const app = createBlaxelProvider({
        apiBase: mock.apiBase,
        runBase: mock.runBase,
        guestExecReadyPollMs: 10,
      });
      const inst = await app.spec.configure(
        { workspace: "acme", memory_mib: 4096, expose_ports: [8080] },
        { instance: "blaxel-test", clock: makeReadCx().clock, net: makeBlaxelNet(mock) },
      );

      // checkReady
      const ready = await inst.checkReady!("api");
      expect(ready.holds).toBe(true);
      expect(ready.detail).toContain("workspace acme");

      // allocate
      const alloc = await inst.allocate!(makeCx("k-alloc"), { name: "box-1", spec: {} });
      expect(alloc.action).toBe("create");
      expect(alloc.resource.name).toBe("box-1");
      expect(alloc.resource.state.kind).toBe("running");
      expect(alloc.resource.generation).toBe(1);
      expect(alloc.resource.address).toContain("box-1-acme.blaxel.run");

      // idempotent replay on allocate
      const replayAlloc = await inst.allocate!(makeCx("k-alloc"), { name: "box-1", spec: {} });
      expect(replayAlloc.repeated).toBe(true);
      expect(replayAlloc.resource.id).toBe(alloc.resource.id);

      // preview
      const preview = await inst.preview!(makeReadCx(), "box-1", 8080);
      expect(preview.url).toContain("box-1-acme.blaxel.run");
      expect(preview.token_protected).toBe(false);

      // run: split stdout/stderr + exit code
      const out1 = collectOutput();
      const ran1 = await inst.run!(
        makeCx("k-run-1"),
        {
          machine: "box-1",
          argv: ["sh", "-c", "printf 'hello-out\\n'; printf 'hello-err\\n' >&2; exit 7"],
          dir: "home",
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out1.writer,
      );
      expect(ran1).toEqual({ kind: "exited", status: 7 });
      expect(out1.stdout()).toBe("hello-out\n");
      expect(out1.stderr()).toBe("hello-err\n");

      // run: UTF-8 + binary inline stdin
      const binPayload = Uint8Array.from([0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x42]);
      const expectedBinHash = createHash("sha256").update(binPayload).digest("hex");
      const out2 = collectOutput();
      const ran2 = await inst.run!(
        makeCx("k-run-2"),
        {
          machine: "box-1",
          argv: ["sh", "-c", "mkdir -p sub && cat > sub/bin.dat && (sha256sum sub/bin.dat 2>/dev/null || shasum -a 256 sub/bin.dat) | awk '{print $1}'"],
          dir: "home",
          stdin: binPayload,
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out2.writer,
      );
      expect(ran2).toEqual({ kind: "exited", status: 0 });
      expect(out2.stdout().trim()).toBe(expectedBinHash);

      // run: under_home directory
      const out3 = collectOutput();
      const ran3 = await inst.run!(
        makeCx("k-run-3"),
        {
          machine: "box-1",
          argv: ["sh", "-c", "ls bin.dat"],
          dir: { under_home: "sub" },
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out3.writer,
      );
      expect(ran3).toEqual({ kind: "exited", status: 0 });
      expect(out3.stdout().trim()).toBe("bin.dat");

      // run: large stdin > INLINE_STDIN_MAX_BYTES uses stageStdinVerified
      const bigPayload = Buffer.alloc(INLINE_STDIN_MAX_BYTES + 4096);
      for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = (i * 31) & 0xff;
      const expectedBigHash = createHash("sha256").update(bigPayload).digest("hex");
      const out4 = collectOutput();
      const ran4 = await inst.run!(
        makeCx("k-run-big"),
        {
          machine: "box-1",
          argv: ["sh", "-c", "(sha256sum 2>/dev/null || shasum -a 256) | awk '{print $1}'"],
          dir: "home",
          stdin: bigPayload,
          timeoutMs: 20_000,
          timeoutRaw: "PT20S",
        },
        out4.writer,
      );
      expect(ran4).toEqual({ kind: "exited", status: 0 });
      expect(out4.stdout().trim()).toBe(expectedBigHash);

      // stop (pause) -> run returns not_running -> start (resume)
      const stopped = await inst.stop!(makeCx("k-stop"), { resource: "box-1", generation: 1 });
      expect(stopped.changed).toBe(true);
      expect(stopped.resource.state.kind).toBe("stopped");
      expect(stopped.resource.generation).toBe(2);

      const outStopped = collectOutput();
      const ranStopped = await inst.run!(
        makeCx("k-run-stopped"),
        { machine: "box-1", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        outStopped.writer,
      );
      expect(ranStopped.kind).toBe("not_running");

      const started = await inst.start!(makeCx("k-start"), { resource: "box-1", generation: 2 });
      expect(started.changed).toBe(true);
      expect(started.resource.state.kind).toBe("running");
      expect(started.resource.generation).toBe(3);

      // stop before capture & in-place restore (Protocol 2: capture and restore in_place require a stopped machine)
      const stoppedForCap = await inst.stop!(makeCx("k-stop-cap"), { resource: "box-1", generation: 3 });
      expect(stoppedForCap.resource.state.kind).toBe("stopped");
      expect(stoppedForCap.resource.generation).toBe(4);

      // capture
      const cap = await inst.capture!(makeCx("k-cap"), { resource: "box-1", generation: 4 });
      expect(cap.action).toBe("checkpoint");
      expect(cap.capture).toStartWith("blaxel-test::");

      // restore in_place: preserves sw.resource_id and increments sw.generation
      const restoredInPlace = await inst.restore!(makeCx("k-res-inplace"), {
        capture: cap.capture,
        into: { in_place: { resource: "box-1", generation: 4 } },
      });
      expect(restoredInPlace.action).toBe("restore");
      expect(restoredInPlace.resource.id).toBe(alloc.resource.id);
      expect(restoredInPlace.resource.generation).toBe(5);
      expect(restoredInPlace.resource.metadata?.["sw.resource_id"]).toBe(alloc.resource.id);
      expect(restoredInPlace.resource.metadata?.["sw.generation"]).toBe("5");

      // restore into new sandbox
      const restoredNew = await inst.restore!(makeCx("k-res-new"), {
        capture: cap.capture,
        into: { new: { name: "box-clone", spec: {} } },
      });
      expect(restoredNew.resource.name).toBe("box-clone");
      expect(restoredNew.resource.state.kind).toBe("running");

      // inventory lists both owned sandboxes
      const inv = await inst.list(makeReadCx(), { names: [] });
      expect(inv.resources.map((r) => r.name).sort()).toEqual(["box-1", "box-clone"]);

      // economics
      const econ = await inst.economics!(makeReadCx());
      expect(econ.billing_model).toBe("included_pool");
      expect(econ.tiers.every((t) => t.stopped_usd_per_day === 0)).toBe(true);
      expect(econ.notes).toContain("Blaxel Sandbox ($200 free sign-up credit with no card; <25ms standby resume)");

      // retire capture
      const retired = await inst.retire!(makeCx("k-retire"), { capture: cap.capture, resource: "box-1" });
      expect(retired.action).toBe("retire");
      expect(mock.snapshots.size).toBe(0);

      // stop before delete (Protocol 2: delete starts from a stopped or broken machine)
      await inst.stop!(makeCx("k-stop-del-1"), { resource: "box-1", generation: 5 });
      await inst.stop!(makeCx("k-stop-del-2"), { resource: "box-clone", generation: 1 });

      // delete both sandboxes
      const del1 = await inst.delete!(makeCx("k-del-1"), { id: restoredInPlace.resource.id, generation: 6 });
      expect(del1.action).toBe("delete");
      const del2 = await inst.delete!(makeCx("k-del-2"), { id: restoredNew.resource.id, generation: 2 });
      expect(del2.action).toBe("delete");
      expect(mock.sandboxes.size).toBe(0);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("refuses 401 credentials, missing exitCode, invalid under_home, and exec concurrency saturation", async () => {
    const dir = mkdtempSync(join(tmpdir(), "blaxel-err-"));
    const mock = await startMockBlaxel(dir);
    try {
      const app = createBlaxelProvider({
        apiBase: mock.apiBase,
        runBase: mock.runBase,
        maxConcurrentExecPerSandbox: 1,
        execSemaphoreWaitMs: 30,
        guestExecReadyPollMs: 10,
      });

      // Bad API key -> SW_PROVIDER_CREDENTIALS_EXPIRED
      const badInst = await app.spec.configure(
        {},
        { instance: "blaxel-bad", clock: makeReadCx().clock, net: makeBlaxelNet(mock, "wrong_key") },
      );
      await expect(badInst.list(makeReadCx("blaxel-bad"), { names: [] })).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
      });

      // Good instance
      const inst = await app.spec.configure(
        {},
        { instance: "blaxel-ok", clock: makeReadCx().clock, net: makeBlaxelNet(mock) },
      );
      await inst.allocate!(makeCx("k-a"), { name: "box-err", spec: {} });

      // Invalid under_home path traversal refused before hitting upstream
      const out = collectOutput();
      await expect(
        inst.run!(
          makeCx("k-bad-dir"),
          { machine: "box-err", argv: ["pwd"], dir: { under_home: "../etc" }, timeoutMs: 5_000, timeoutRaw: "PT5S" },
          out.writer,
        ),
      ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });

      // Missing exitCode fails closed (never coerced to 0)
      mock.server.injectStatus(200, { status: "completed", stdout: "hi" }, { method: "POST", pathPrefix: "/run/" });
      await expect(
        inst.run!(
          makeCx("k-no-exit"),
          { machine: "box-err", argv: ["echo", "hi"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
          out.writer,
        ),
      ).rejects.toThrow();

      // Concurrency saturation -> SW_PROVIDER_RATE_LIMITED
      const p1 = inst.run!(
        makeCx("k-slow-1"),
        { machine: "box-err", argv: ["sleep", "0.2"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collectOutput().writer,
      );
      await Bun.sleep(10);
      let rateErr: unknown;
      try {
        await inst.run!(
          makeCx("k-slow-2"),
          { machine: "box-err", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
          collectOutput().writer,
        );
      } catch (err) {
        rateErr = err;
      }
      await p1;
      expect(rateErr).toBeInstanceOf(Refusal);
      expect((rateErr as Refusal).reason).toBe(SW_PROVIDER_RATE_LIMITED);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
